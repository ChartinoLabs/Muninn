"""Parse NX-OS 'show fabricpath isis adjacency' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._tables import blocks, insert, lines
from .show_isis_adjacency import IsisVrf, parse_adjacencies

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fabricpath_isis_adjacency import (
        ShowFabricpathIsisAdjacencyResultWithNulls,
    )


Domain = Annotated[str, SchemaDoc("FabricPath IS-IS domain.")]


class ShowFabricpathIsisAdjacencyResult(TypedDict):
    """IS-IS adjacency databases by FabricPath domain."""

    domains: dict[Domain, IsisVrf]


@register(OS.CISCO_NXOS, "show fabricpath isis adjacency")
class ShowFabricpathIsisAdjacencyParser(
    BaseParser[
        ShowFabricpathIsisAdjacencyResult, "ShowFabricpathIsisAdjacencyResultWithNulls"
    ]
):
    """Parse show fabricpath isis adjacency on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFabricpathIsisAdjacencyResult:
        """Parse the CLI output."""
        domains: dict[str, IsisVrf] = {}
        header = r"Fabricpath IS-IS domain: (\S+) Fabricpath IS-IS adjacency database:"
        for match, rows in blocks(lines(output), header):
            insert(domains, match[1], parse_adjacencies(rows))
        return {"domains": domains}
