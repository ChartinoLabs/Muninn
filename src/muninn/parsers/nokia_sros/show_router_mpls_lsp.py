"""Parser for 'show router mpls lsp' on Nokia SR OS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._router_table import (
    address_line,
    data_lines,
    match_row,
    read_table,
    records,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_mpls_lsp import (
        ShowRouterMplsLspResultWithNulls,
    )


LspName = Annotated[str, SchemaDoc("MPLS label switched path name.")]


class MplsLspEntry(TypedDict):
    """Tunnel ID, fast fail configuration, states, and destination."""

    tunnel_id: int
    fastfail_config: str
    admin_state: str
    oper_state: str
    to: NotRequired[str]


class ShowRouterMplsLspResult(TypedDict):
    """MPLS LSPs by name with the reported type and total."""

    lsp_type: str
    lsps: dict[LspName, MplsLspEntry]
    total_lsps: int


@register(OS.NOKIA_SROS, "show router mpls lsp")
class ShowRouterMplsLspParser(
    BaseParser[ShowRouterMplsLspResult, "ShowRouterMplsLspResultWithNulls"]
):
    """Parse 'show router mpls lsp' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowRouterMplsLspResult:
        """Read each LSP and its indented destination address."""
        title, rows, totals = read_table(
            data_lines(output),
            r"MPLS LSPs \(([^)]+)\)",
            ("LSP Name Tun Fastfail Adm Opr", "To Id Config"),
            r"LSPs\s*:\s*(\d+)",
        )
        lsps: dict[str, MplsLspEntry] = {}
        for line, details in records(rows):
            row = match_row(r"(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)", line)
            if row[1] in lsps:
                raise ValueError(f"Duplicate LSP: {line}")
            entry = MplsLspEntry(
                tunnel_id=int(row[2]),
                fastfail_config=row[3],
                admin_state=row[4],
                oper_state=row[5],
            )
            if address := address_line(details):
                entry["to"] = address
            lsps[row[1]] = entry
        return {"lsp_type": title[1], "lsps": lsps, "total_lsps": int(totals[1])}
