"""Parse Alcatel-Lucent AOS 'show linkagg alias' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    cells,
    columns,
    insert,
    lines,
    named_rows,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_linkagg_alias import (
        ShowLinkaggAliasResultWithNulls,
    )


AggregateNumber = Annotated[str, SchemaDoc("Link aggregate number.")]


class Aggregate(TypedDict, total=False):
    """Link aggregate state and attached and selected port counts."""

    aggregate: str
    size: int
    admin_state: str
    oper_state: str
    attached_ports: int
    selected_ports: int
    name: str


class ShowLinkaggAliasResult(TypedDict):
    """Link aggregates by number."""

    aggregates: dict[AggregateNumber, Aggregate]


_HEADING = "Admin Oper Att/Sel Number Aggregate Size state state Ports Name"
_FIELDS = (
    "aggregate",
    "size",
    "admin_state",
    "oper_state",
    "attached_ports",
    "selected_ports",
    "name",
)


@register(OS.ALCATEL_AOS, "show linkagg alias")
class ShowLinkaggAliasParser(
    BaseParser[ShowLinkaggAliasResult, "ShowLinkaggAliasResultWithNulls"]
):
    """Parse 'show linkagg alias'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLinkaggAliasResult:
        """Parse the output of 'show linkagg alias'."""
        _, cuts, rows = table(lines(output, cls.command, aligned=True), _HEADING)
        if len(cuts) != len(_FIELDS) - 1:
            raise ValueError("Invalid aggregate table divider")
        # Att/Sel holds two counts under one column heading.
        cuts.insert(-1, cuts[-2] + 4)
        result = ShowLinkaggAliasResult(aggregates={})
        for row in named_rows(rows, cuts):
            index, *values = columns(row, cuts, name=True)
            if not index.isdecimal():
                raise ValueError(f"Invalid aggregate: {row}")
            fields = cells(
                row,
                _FIELDS,
                values,
                numbers=("size", "attached_ports", "selected_ports"),
            )
            insert(result["aggregates"], index, cast(Aggregate, fields), row)
        return result
