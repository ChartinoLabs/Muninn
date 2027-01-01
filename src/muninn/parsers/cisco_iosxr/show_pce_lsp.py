"""Parse IOS-XR show pce lsp."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import fields
from ._mpls import IP_ADDRESS, binding_sid

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pce_lsp import ShowPceLspResultWithNulls

PccAddress = Annotated[str, SchemaDoc("Path computation client's IP address.")]
TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]
LspIndex = Annotated[str, SchemaDoc("LSP index in brackets under the tunnel name.")]


MAXIMUM_SID_DEPTH = r"Maximum SID Depth: (?P<n_maximum_sid_depth>.+)"


class Lsp(TypedDict, total=False):
    """PCC tunnel path."""

    source: str
    destination: str
    tunnel_id: int
    lsp_id: int
    admin_state: str
    operational_state: str
    setup_type: str
    binding_sid: int | str
    maximum_sid_depth: int


Tunnels = dict[PccAddress, dict[TunnelName, dict[LspIndex, Lsp]]]


def _field(entry: Lsp, line: str) -> None:
    if line.startswith("source "):
        m = re.fullmatch(
            rf"source ({IP_ADDRESS}), destination ({IP_ADDRESS}),"
            r" tunnel ID (\d+), LSP ID (\d+)",
            line,
        )
        if not m:
            raise ValueError("Malformed LSP endpoints")
        entry.update(
            source=m[1], destination=m[2], tunnel_id=int(m[3]), lsp_id=int(m[4])
        )
    elif m := re.fullmatch(r"State: Admin ([^,]+), Operation (.+)", line):
        entry.update(admin_state=m[1], operational_state=m[2])
    elif line.startswith("State: "):
        raise ValueError("Invalid PCE LSP state")
    elif m := re.fullmatch(r"Setup type: (.+)", line):
        entry["setup_type"] = m[1]
    elif m := re.fullmatch(r"Binding SID: (.+)", line):
        if m[1].lower() in {"-", "n/a", "none"}:
            return
        entry["binding_sid"] = binding_sid(m[1])
    else:
        fields(entry, line, (MAXIMUM_SID_DEPTH,))


def _pcc(line: str) -> str:
    m = re.fullmatch(rf"PCC ({IP_ADDRESS}):", line)
    if not m:
        raise ValueError("Invalid PCC address")
    return m[1]


@register(OS.CISCO_IOSXR, "show pce lsp")
class ShowPceLspParser(BaseParser[Tunnels, "ShowPceLspResultWithNulls"]):
    """Parse pce lsp output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Tunnels:
        """Return structured pce lsp data."""
        result: Tunnels = {}
        pcc = None
        paths = None
        entry = None
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line == "PCE's tunnel database:":
                header = True
            elif line.startswith("PCC "):
                pcc = result.setdefault(_pcc(line), {})
                paths = entry = None
            elif line.startswith("Tunnel Name:"):
                name = line.partition(":")[2].strip()
                if pcc is None or not name:
                    raise ValueError("Tunnel without PCC")
                paths = pcc.setdefault(name, {})
                entry = None
            elif line.startswith("LSP["):
                m = re.fullmatch(r"LSP\[(\d+)\]:", line)
                if not m or paths is None or m[1] in paths:
                    raise ValueError("Invalid or duplicate LSP")
                entry = paths[m[1]] = Lsp()
            elif entry is not None:
                _field(entry, line)
        if not (header or result) or any(
            not tunnels
            or any(not paths or not all(paths.values()) for paths in tunnels.values())
            for tunnels in result.values()
        ):
            raise ValueError("Missing PCE LSP data")
        return result
