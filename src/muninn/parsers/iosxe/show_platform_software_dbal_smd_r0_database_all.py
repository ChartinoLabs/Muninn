"""Parse IOS-XE DBAL database counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder, sparse_row
from ._qfp_datapath import count_fields
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_dbal_smd_r0_database_all import (
        ShowDbalSmdDatabaseAllResultWithNulls,
    )

DatabaseName = Annotated[str, SchemaDoc("DBAL database name.")]


class Database(TypedDict, total=False):
    """Mode, batches, and tunnel counters."""

    db_mode: str
    batches_waiting: int
    batches_in_process: int
    batches_done: int
    tunnels_active: int
    tunnels_closed: int


class ShowDbalSmdDatabaseAllResult(TypedDict):
    """DBAL statistics by database name."""

    databases: dict[DatabaseName, Database]


@register(OS.CISCO_IOSXE, "show platform software dbal smd R0 database all")
class ShowDbalSmdDatabaseAllParser(
    BaseParser[ShowDbalSmdDatabaseAllResult, "ShowDbalSmdDatabaseAllResultWithNulls"]
):
    """Parse DBAL database counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowDbalSmdDatabaseAllResult:
        """Read DBAL database counters."""
        lines = Lines.from_rows(cli_lines(output))
        heading = lines.expect(
            r"db name\s+db mode\s+batches waiting\s+batches in process\s+"
            r"batches done\s+tunnels active\s+tunnels closed"
        )
        lines.expect("-+")
        gaps = tuple(m.end() - 1 for m in re.finditer(r"\s{2,}", heading[0]))
        result = ShowDbalSmdDatabaseAllResult(databases={})
        while lines.rows:
            line = lines.rows.popleft()
            if gaps and len(line) >= gaps[0] and len(line.split()) == 1 and lines.rows:
                line += " " + lines.rows.popleft()
            row = re.fullmatch(
                rf"(\S+)\s+({PLACEHOLDER}|\S+)" + rf"\s+{NUMBER}" * 5,
                sparse_row(line, gaps),
            )
            if not row:
                raise ValueError(f"Invalid database row: {line}")
            entry = cast(
                Database,
                count_fields(
                    row.groups()[2:],
                    "batches_waiting",
                    "batches_in_process",
                    "batches_done",
                    "tunnels_active",
                    "tunnels_closed",
                ),
            )
            if not is_placeholder(row[2]):
                entry["db_mode"] = row[2]
            add(result["databases"], row[1], entry, row[0])
        if not result["databases"]:
            raise ValueError("Missing database rows")
        return result
