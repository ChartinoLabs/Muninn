"""Parse IOS-XE 'show mpls tp tunnel-tp <tunnel> lsps detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add
from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_tp_tunnel_tp_lsps_detail import (
        ShowMplsTpTunnelTpLspsDetailResultWithNulls,
    )


TunnelId = Annotated[str, SchemaDoc("MPLS-TP tunnel number.")]
LspType = Annotated[str, SchemaDoc("LSP role printed before the LSP number.")]


class Endpoint(TypedDict):
    """Global, node, and tunnel identifiers."""

    global_id: str
    node_id: str
    tunnel: str


class Lsp(TypedDict):
    """Operational status and optional forwarding details."""

    state: str
    lsp_num: str
    bfd_state: NotRequired[str]
    lockout: NotRequired[str]
    fault_oam: NotRequired[str]
    signal_degrade: NotRequired[str]
    lsp_id: NotRequired[str]
    role: NotRequired[str]
    role_state: NotRequired[str]
    in_label: NotRequired[str]
    label_table: NotRequired[str]
    out_label: NotRequired[str]
    outgoing_tp_link: NotRequired[str]
    interface: NotRequired[str]
    forwarding: NotRequired[str]
    bandwidth: NotRequired[int]
    bandwidth_status: NotRequired[str]


class Tunnel(TypedDict):
    """Endpoints, state, and protection settings for one tunnel."""

    src: Endpoint
    dst: Endpoint
    description: NotRequired[str]
    admin: str
    oper: str
    bandwidth: NotRequired[int]
    bfd_template: NotRequired[str]
    protection_trigger: NotRequired[list[str]]
    psc: NotRequired[str]
    lsps: NotRequired[dict[LspType, Lsp]]


class ShowMplsTpTunnelTpLspsDetailResult(TypedDict):
    """Transport profile tunnels by number."""

    tunnels: dict[TunnelId, Tunnel]


def _endpoint(lines: MplsLines, side: str) -> Endpoint:
    row = lines.take(rf"{side} global id:\s+(\S+)\s+node id:\s+(\S+)\s+tunnel:\s+(\S+)")
    return Endpoint(global_id=row[1], node_id=row[2], tunnel=row[3])


def _forwarding(lines: MplsLines, path: Lsp) -> None:
    if labels := lines.accept(r"in label (\S+)\s+label table (\S+)\s+out label (\S+)"):
        for key, value in zip(
            ("in_label", "label_table", "out_label"), labels.groups(), strict=True
        ):
            if has_value(value):
                cast(dict, path)[key] = value
    if link := lines.accept(
        rf"outgoing tp-link (\S+)\s+interface(?: ({INTERFACE_NAME}|{PLACEHOLDER}))?"
    ):
        if has_value(link[1]):
            path["outgoing_tp_link"] = link[1]
        if link[2] and has_value(link[2]):
            path["interface"] = canonical_interface_name(link[2], os=OS.CISCO_IOSXE)
    if state := lines.accept(rf"Forwarding:\s+(.+),\s+Bandwidth:\s+{NUMBER} (.+)"):
        path["forwarding"] = state[1]
        if state[2]:
            path["bandwidth"] = int(state[2])
        path["bandwidth_status"] = state[3]


def _lsp(lines: MplsLines, header: re.Match[str]) -> Lsp:
    path = Lsp(state=header[2], lsp_num=header[3])
    for label, key in (
        ("BFD State", "bfd_state"),
        ("Lockout", "lockout"),
        ("Fault OAM", "fault_oam"),
        ("Signal Degrade", "signal_degrade"),
    ):
        if (row := lines.accept(rf"{label}\s*:\s+(.+)")) and has_value(row[1]):
            cast(dict, path)[key] = row[1]
    if identifier := lines.accept(r"(\S+::\S+)\s+\((\S+)/(\S+)\)"):
        path["lsp_id"] = identifier[1]
        path["role"] = identifier[2]
        path["role_state"] = identifier[3]
    _forwarding(lines, path)
    return path


def _tunnel(lines: MplsLines) -> Tunnel:
    src = _endpoint(lines, "src")
    dst = _endpoint(lines, "dst")
    description = lines.accept(r"description:\s*(.*)")
    status = lines.take(r"Admin:\s+(.+?)\s+Oper:\s+(.+)")
    entry = Tunnel(src=src, dst=dst, admin=status[1], oper=status[2])
    if description and has_value(description[1]):
        entry["description"] = description[1]
    if (bw := lines.accept(rf"bandwidth:\s+{NUMBER}")) and bw[1]:
        entry["bandwidth"] = int(bw[1])
    if (bfd := lines.accept(r"BFD template:\s+(.+)")) and has_value(bfd[1]):
        entry["bfd_template"] = bfd[1]
    if (trigger := lines.accept(r"protection trigger:\s+(.+)")) and has_value(
        trigger[1]
    ):
        entry["protection_trigger"] = trigger[1].split()
    if psc := lines.accept(r"PSC:\s+(.+)"):
        entry["psc"] = psc[1]
    while header := lines.accept(r"(\S+)-lsp:\s+(.+?)\s+lsp num (\d+)"):
        add(entry.setdefault("lsps", {}), header[1], _lsp(lines, header), header[0])
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show mpls tp tunnel-tp (?P<tunnel>\d+) lsps detail",
    doc_template="show mpls tp tunnel-tp <tunnel> lsps detail",
)
class ShowMplsTpTunnelTpLspsDetailParser(
    BaseParser[
        ShowMplsTpTunnelTpLspsDetailResult,
        "ShowMplsTpTunnelTpLspsDetailResultWithNulls",
    ]
):
    """Read MPLS-TP tunnel endpoints and individual LSPs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTpTunnelTpLspsDetailResult:
        """Read MPLS-TP tunnel endpoints and individual LSPs."""
        lines = MplsLines(output)
        tunnels: dict[str, Tunnel] = {}
        while header := lines.accept(r"MPLS-TP tunnel (\d+):"):
            add(tunnels, header[1], _tunnel(lines), header[0])
        lines.finish()
        if not tunnels:
            raise ValueError("Missing MPLS-TP tunnels")
        return {"tunnels": tunnels}
