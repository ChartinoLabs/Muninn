"""Parse IOS-XE FED memory database object counts."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_memory_database_fed import (
        ShowMemoryDatabaseFedResultWithNulls,
    )


Component = Annotated[str, SchemaDoc("FED component name.")]
ObjectType = Annotated[
    str, SchemaDoc("Full object type identifier printed after type.")
]


class ObjectCounts(TypedDict):
    """Created, destroyed, and outstanding objects."""

    created: NotRequired[int]
    destroyed: NotRequired[int]
    diff: NotRequired[int]


class ShowMemoryDatabaseFedResult(TypedDict):
    """Object counts by component and type."""

    components: dict[Component, dict[ObjectType, ObjectCounts]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software memory database fed switch (?P<switch>[^\s|]+)",
    doc_template="show platform software memory database fed switch <switch>",
)
class ShowMemoryDatabaseFedParser(
    BaseParser[ShowMemoryDatabaseFedResult, "ShowMemoryDatabaseFedResultWithNulls"]
):
    """Parse FED memory database object counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMemoryDatabaseFedResult:
        """Read FED memory database object counts."""
        lines = Lines.from_rows(cli_lines(output))
        components: dict[str, dict[str, ObjectCounts]] = {}
        while lines.rows:
            row = lines.expect(
                rf"\[(\S+)\]\s+type\s+(\S+)\s+created:\s*{NUMBER}\s+destroyed:\s*{NUMBER}\s+diff:\s*{NUMBER}"
            )
            entry = ObjectCounts()
            if row[3]:
                entry["created"] = int(row[3])
            if row[4]:
                entry["destroyed"] = int(row[4])
            if row[5]:
                entry["diff"] = int(row[5])
            add(components.setdefault(row[1], {}), row[2], entry, row[0])
        if not components:
            raise ValueError("Missing FED memory database rows")
        return {"components": components}
