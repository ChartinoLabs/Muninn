"""Parse Huawei VRP 'display mpls te tunnel' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import count, insert, lines
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_mpls_te_tunnel import (
        DisplayMplsTeTunnelResultWithNulls,
    )


TunnelName = Annotated[str, SchemaDoc("Traffic engineering tunnel name.")]
LspId = Annotated[str, SchemaDoc("Label switched path ID.")]


class Path(TypedDict):
    """Endpoints, labels and role of a label switched path."""

    ingress_lsr_id: str
    destination: str
    in_label: NotRequired[int]
    out_label: NotRequired[int]
    role: NotRequired[str]


class DisplayMplsTeTunnelResult(TypedDict):
    """Label switched paths by tunnel name and LSP ID."""

    tunnels: dict[TunnelName, dict[LspId, Path]]


_PATH = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+(\d+)\s+"
    r"([Nn]/[Aa]|[^/\s]+)/([Nn]/[Aa]|[^/\s]+)\s+(\S+)\s+(\S+)"
)


@register(OS.HUAWEI_VRP, "display mpls te tunnel")
class DisplayMplsTeTunnelParser(
    BaseParser[DisplayMplsTeTunnelResult, "DisplayMplsTeTunnelResultWithNulls"]
):
    """Parse 'display mpls te tunnel'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayMplsTeTunnelResult:
        """Parse the output of 'display mpls te tunnel'."""
        rows = lines(output)
        if rows[0] == "* means the LSP is detour LSP":
            rows.pop(0)
        if (
            not rows
            or " ".join(rows[0].split())
            != "Ingress LsrId Destination LSPID In/OutLabel R Tunnel-name"
        ):
            raise ValueError(f"Invalid tunnel heading: {rows[:1]}")
        result = DisplayMplsTeTunnelResult(tunnels={})
        for row in rows[1:]:
            if row == "R: Role, I: Ingress, T: Transit, E: Egress":
                continue
            match = _PATH.fullmatch(row)
            if not match:
                raise ValueError(f"Invalid LSP row: {row}")
            ingress, destination, lsp, incoming, outgoing, role, name = match.groups()
            path = Path(ingress_lsr_id=ingress, destination=destination)
            if (number := count(incoming, row)) is not None:
                path["in_label"] = number
            if (number := count(outgoing, row)) is not None:
                path["out_label"] = number
            if populated(role):
                path["role"] = role
            insert(result["tunnels"].setdefault(name, {}), lsp, path, row)
        if not result["tunnels"]:
            raise ValueError("Missing tunnel rows")
        return result
