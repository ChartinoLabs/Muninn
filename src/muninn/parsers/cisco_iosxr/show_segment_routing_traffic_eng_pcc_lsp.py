"""Parse IOS-XR show segment-routing traffic-eng pcc lsp."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import MISSING, NUMBER, Lines, numbers
from ._mpls import IP_ADDRESS, binding_sid
from .show_pce_lsp import Lsp, LspIndex

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_segment_routing_traffic_eng_pcc_lsp import (
        ResultWithNulls,
    )


SymbolicName = Annotated[str, SchemaDoc("Symbolic name of the SR policy.")]


class Result(TypedDict):
    """SR policies by symbolic name and LSP index."""

    policies: dict[SymbolicName, dict[LspIndex, Lsp]]


def _path(lines: Lines) -> Lsp:
    endpoints = lines.take(
        rf"Source ({IP_ADDRESS}|{MISSING}), Destination ({IP_ADDRESS}|{MISSING}), "
        rf"Tunnel ID {NUMBER}, LSP ID {NUMBER}"
    )
    path = Lsp()
    if endpoints:
        path.update(Lsp(**numbers(tunnel_id=endpoints[3], lsp_id=endpoints[4])))
        if not placeholder(endpoints[1]):
            path["source"] = endpoints[1]
        if not placeholder(endpoints[2]):
            path["destination"] = endpoints[2]
    if state := lines.take(r"State: Admin ([^,]+), Operation (.+)"):
        if not placeholder(state[1]):
            path["admin_state"] = state[1]
        if not placeholder(state[2]):
            path["operational_state"] = state[2]
    setup = lines.take(r"Setup type: (.+)")
    if setup and not placeholder(setup[1]):
        path["setup_type"] = setup[1]
    sid = lines.take(r"Binding SID: (.+)")
    if sid and not placeholder(sid[1]):
        path["binding_sid"] = binding_sid(sid[1])
    if not path:
        raise ValueError(lines.line or "Missing LSP data")
    return path


@register(OS.CISCO_IOSXR, "show segment-routing traffic-eng pcc lsp")
class ShowSegmentRoutingTrafficEngPccLspParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show segment-routing traffic-eng pcc lsp output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("PCC's SR policy database:")
        lines.require("-+")
        result = Result(policies={})
        while lines.line:
            name = lines.require(r"Symbolic Name: (.+)")
            check_new(result["policies"], name[1], name[0])
            paths: dict[str, Lsp] = {}
            while index := lines.take(r"LSP\[(\d+)\]:"):
                check_new(paths, index[1], index[0])
                paths[index[1]] = _path(lines)
            if not paths:
                raise ValueError(lines.line or name[0])
            result["policies"][name[1]] = paths
        if not result["policies"]:
            raise ValueError("Missing SR policies")
        return result
