"""Parse Brocade NetIron 'show mpls lsp' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    cells,
    columns,
    heading,
    insert,
    lines,
    match,
    port,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_mpls_lsp import (
        ShowMplsLspResultWithNulls,
    )


LspName = Annotated[str, SchemaDoc("Label-switched path name.")]


class Lsp(TypedDict):
    """LSP destination, states, and tunnel details."""

    to: str
    admin_state: NotRequired[str]
    oper_state: NotRequired[str]
    tunnel_interface: NotRequired[str]
    up_down_times: NotRequired[int]
    retry_number: NotRequired[int]
    active_path: NotRequired[str]


class ShowMplsLspResult(TypedDict):
    """Label-switched paths by name."""

    lsps: dict[LspName, Lsp]


@register(OS.BROCADE_NETIRON, "show mpls lsp")
class ShowMplsLspParser(BaseParser[ShowMplsLspResult, "ShowMplsLspResultWithNulls"]):
    """Parse 'show mpls lsp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLspResult:
        """Parse the output of 'show mpls lsp'."""
        rows = heading(
            lines(output, cls.command, wrapped=True),
            "Note: LSPs marked with * are taking a Secondary Path",
            "Admin Oper Tunnel Up/Dn Retry Active",
            "Name To State State Intf Times No. Path",
        )
        lsps: dict[str, Lsp] = {}
        for row in rows:
            found = match(rf"(.+?)\s+({IPV4_ADDRESS})\s+(.+)", row)
            name, to = found[1], found[2]
            admin, oper, tunnel, times, retry, path = columns(
                row, found.start(3), (0, 6, 12, 21, 27, 33), multiword_last=True
            )
            entry = Lsp(to=to)
            keys = (
                "admin_state",
                "oper_state",
                "up_down_times",
                "retry_number",
                "active_path",
            )
            cast(dict, entry).update(
                cells(
                    row,
                    keys,
                    (admin, oper, times, retry, path),
                    numbers=("up_down_times", "retry_number"),
                )
            )
            if populated(tunnel):
                entry["tunnel_interface"] = port(tunnel)
            insert(lsps, name, entry, row)
        return {"lsps": lsps}
