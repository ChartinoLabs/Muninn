"""Parse IOS-XE 'show mpls traffic-eng fast-reroute database detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, counter_fields
from ._mpls import MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_traffic_eng_fast_reroute_database_detail import (
        ShowMplsTrafficEngFastRerouteDatabaseDetailResultWithNulls,
    )


TunnelId = Annotated[str, SchemaDoc("Traffic engineering tunnel ID.")]
Destination = Annotated[str, SchemaDoc("Sub-LSP destination address.")]
LspId = Annotated[str, SchemaDoc("Label switched path ID.")]


class Summary(TypedDict, total=False):
    """Reported protection and activity counts."""

    protected_interfaces: int
    protected_lsps_sub_lsps: int
    backup_tunnels: int
    active_interfaces: int
    frr_active_tunnels: int


class Lsp(TypedDict):
    """LSP destination, state, and forwarding labels."""

    destination: str
    state: str
    in_label: NotRequired[str]
    out_interface: NotRequired[str]
    out_label: NotRequired[str]
    frr_interface: NotRequired[str]
    frr_label: NotRequired[str]


Paths = dict[SourceAddress, dict[TunnelId, dict[LspId, Lsp]]]


class ShowMplsTrafficEngFastRerouteDatabaseDetailResult(TypedDict):
    """FRR database by source, tunnel ID, and LSP ID."""

    summary: Summary
    p2p_lsps: NotRequired[Paths]
    p2mp_sub_lsps: NotRequired[
        dict[SourceAddress, dict[TunnelId, dict[LspId, dict[Destination, Lsp]]]]
    ]


def _lsp(lines: MplsLines) -> Lsp:
    entry = Lsp(
        destination=lines.take(r"Destination:\s+(\S+)")[1],
        state=lines.take(r"State\s*:\s+(.+)")[1],
    )
    if (row := lines.accept(r"InLabel\s*:\s+(.+)")) and has_value(row[1]):
        entry["in_label"] = row[1]
    for label, key in (("OutLabel", "out"), ("FRR OutLabel", "frr")):
        if (row := lines.accept(rf"{label}\s*:\s+(.+)")) and has_value(row[1]):
            pair = re.fullmatch(rf"({INTERFACE_NAME}):(.*)", row[1])
            if not pair:
                raise ValueError(f"Invalid output label: {row[0]}")
            cast(dict, entry)[key + "_interface"] = canonical_interface_name(
                pair[1], os=OS.CISCO_IOSXE
            )
            if has_value(pair[2]):
                cast(dict, entry)[key + "_label"] = pair[2]
    return entry


def _paths(lines: MplsLines, *, multipoint: bool) -> dict:
    paths: dict = {}
    while row := lines.accept(r"Tun ID: (\d+), LSP ID: (\d+), Source: (\S+)"):
        tunnel = paths.setdefault(row[3], {}).setdefault(row[1], {})
        entry = _lsp(lines)
        if multipoint:
            add(tunnel.setdefault(row[2], {}), entry["destination"], entry, row[0])
        else:
            add(tunnel, row[2], entry, row[0])
    return paths


@register(OS.CISCO_IOSXE, "show mpls traffic-eng fast-reroute database detail")
class ShowMplsTrafficEngFastRerouteDatabaseDetailParser(
    BaseParser[
        ShowMplsTrafficEngFastRerouteDatabaseDetailResult,
        "ShowMplsTrafficEngFastRerouteDatabaseDetailResultWithNulls",
    ]
):
    """Read fast reroute totals and label forwarding details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngFastRerouteDatabaseDetailResult:
        """Read fast reroute totals and label forwarding details."""
        lines = MplsLines(output)
        lines.take("FRR Database Summary:")
        labels = {
            "Protected interfaces": "protected_interfaces",
            "Protected LSPs/Sub-LSPs": "protected_lsps_sub_lsps",
            "Backup tunnels": "backup_tunnels",
            "Active interfaces": "active_interfaces",
            "FRR Active tunnels": "frr_active_tunnels",
        }
        rows = []
        while lines.line and lines.line not in {"P2P LSPs:", "P2MP Sub-LSPs:"}:
            rows.append(lines.take(r".+")[0])
        result = ShowMplsTrafficEngFastRerouteDatabaseDetailResult(
            summary=cast(Summary, counter_fields(rows, labels))
        )
        if lines.accept("P2P LSPs:"):
            result["p2p_lsps"] = _paths(lines, multipoint=False)
        if lines.accept("P2MP Sub-LSPs:"):
            result["p2mp_sub_lsps"] = _paths(lines, multipoint=True)
        lines.finish()
        return result
