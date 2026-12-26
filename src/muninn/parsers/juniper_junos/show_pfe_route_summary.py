"""Parser for 'show pfe route summary' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    blocks,
    counters,
    insert_unique,
    output_lines,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_pfe_route_summary import (
        ShowPfeRouteSummaryResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Packet forwarding engine slot number.")]
TableIndex = Annotated[str, SchemaDoc("Route table index or Default.")]


class TableEntry(TypedDict, total=False):
    """Route count and size in the CLI's Size(b) column."""

    routes: int
    size_b: int


class ShowPfeRouteSummaryResult(TypedDict):
    """Route tables by slot, address family, and table index."""

    slots: dict[Slot, dict[AddressFamily, dict[TableIndex, TableEntry]]]


def _tables(rows: list[str]) -> dict[str, TableEntry]:
    if (
        len(rows) < 3
        or rows[0].split() != ["Index", "Routes", "Size(b)"]
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(rows[1])
    ):
        raise ValueError(f"Invalid PFE route table: {rows}")
    tables: dict[str, TableEntry] = {}
    for line in rows[2:]:
        if not (m := re.fullmatch(rf"(\S+)\s+({COUNT})\s+({COUNT})", line)):
            raise ValueError(f"Invalid PFE route: {line}")
        insert_unique(
            tables,
            m[1],
            cast(TableEntry, counters(("routes", "size_b"), m.groups()[1:])),
            line,
        )
    return tables


@register(OS.JUNIPER_JUNOS, "show pfe route summary")
class ShowPfeRouteSummaryParser(
    BaseParser[ShowPfeRouteSummaryResult, "ShowPfeRouteSummaryResultWithNulls"]
):
    """Parse Junos PFE route summaries output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPfeRouteSummaryResult:
        """Read the route tables for each slot and address family."""
        result = ShowPfeRouteSummaryResult(slots={})
        for slot, lines in blocks(output_lines(output), re.compile(r"Slot\s+(\d+)")):
            families: dict[str, dict[str, TableEntry]] = {}
            for family, rows in blocks(lines, re.compile(r"(.+) Route Tables:")):
                insert_unique(families, family[1], _tables(rows), family[0])
            if not families:
                raise ValueError(f"No tables under {slot[0]}")
            insert_unique(result["slots"], slot[1], families, slot[0])
        return result
