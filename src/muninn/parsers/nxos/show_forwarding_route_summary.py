"""Parse NX-OS 'show forwarding route summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._routing import MISSING, present
from ._tables import blocks, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_route_summary import (
        ShowForwardingRouteSummaryResultWithNulls,
    )


Mode = Annotated[str, SchemaDoc("Forwarding mode number.")]
Table = Annotated[str, SchemaDoc("Forwarding table label.")]


class Capacity(TypedDict):
    """Table size and optional reservation in the printed units."""

    size_k: NotRequired[int]
    reservation: NotRequired[str]


class ModeTables(TypedDict, total=False):
    """Per-family capacities and tables without a family label."""

    address_families: dict[AddressFamily, dict[Table, Capacity]]
    tables: dict[Table, Capacity]


class ShowForwardingRouteSummaryResult(TypedDict):
    """Forwarding table capacities by mode."""

    modes: dict[Mode, ModeTables]


_CAPACITY = re.compile(
    rf"(\d+[kK]|{MISSING}) (?:(IPv\d|[Vv]\d) )?([\w ]+?)(?: \(([^)]+)\))?"
)


def _mode(header: str, rows: list[str]) -> ModeTables:
    mode = ModeTables()
    for line in rows:
        for part in re.split(rf"/(?=\d|{MISSING})", line):
            if not (match := _CAPACITY.fullmatch(part)):
                raise ValueError(f"Invalid table size: {line}")
            table = Capacity()
            if present(match[1]):
                table["size_k"] = int(match[1][:-1])
            if present(match[4]):
                table["reservation"] = match[4]
            if match[2]:
                families = mode.setdefault("address_families", {})
                tables = families.setdefault(match[2], {})
            else:
                tables = mode.setdefault("tables", {})
            insert(tables, match[3], table, line)
    if not mode:
        raise ValueError(f"Missing table sizes: {header}")
    return mode


@register(OS.CISCO_NXOS, "show forwarding route summary")
class ShowForwardingRouteSummaryParser(
    BaseParser[
        ShowForwardingRouteSummaryResult, "ShowForwardingRouteSummaryResultWithNulls"
    ]
):
    """Parse show forwarding route summary on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowForwardingRouteSummaryResult:
        """Read the CLI output."""
        modes: dict[str, ModeTables] = {}
        for header, rows in blocks(lines(output), r"Mode (\d+):"):
            insert(modes, header[1], _mode(header[0], rows), header[0])
        return {"modes": modes}
