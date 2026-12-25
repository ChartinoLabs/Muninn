"""Parse IOS-XE 'show bgp l2vpn evpn evi route-type' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._evpn import add, interface, present
from muninn.parsers.iosxe._mpls import NUMBER, PLACEHOLDER, MplsLines
from muninn.parsers.iosxe._multicast import read_fields
from muninn.parsers.iosxe.show_bgp_all_detail import DetailedRoute
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_l2vpn_evpn_evi_route_type import (
        ShowBgpL2vpnEvpnEviRouteTypeResultWithNulls,
    )


TableName = Annotated[str, SchemaDoc("BGP table name for the EVPN instance.")]


class Pmsi(TypedDict):
    """PMSI tunnel attribute."""

    flags: NotRequired[str]
    tunnel_type: NotRequired[str]
    length: NotRequired[int]
    vni: NotRequired[int]
    tunnel_identifier: NotRequired[str]


class LocalVtep(TypedDict):
    """Local IRB VXLAN VTEP information."""

    vrf: NotRequired[str]
    l3_vni: NotRequired[int]
    local_router_mac: NotRequired[str]
    core_irb_interface: NotRequired[str]
    vtep_ip: NotRequired[str]


class EvpnPath(TypedDict):
    """One path, including any imported route and tunnel attributes."""

    refresh_epoch: NotRequired[int]
    as_path: NotRequired[str]
    imported_from_prefix: NotRequired[str]
    imported_from_scope: NotRequired[str]
    next_hop: str
    next_hop_metric: NotRequired[int]
    via: NotRequired[str]
    from_peer: str
    router_id: str
    origin: NotRequired[str]
    metric: NotRequired[int]
    localpref: NotRequired[int]
    weight: NotRequired[int]
    flags: NotRequired[list[str]]
    community: NotRequired[str]
    extended_community: NotRequired[str]
    originator: NotRequired[str]
    cluster_list: NotRequired[str]
    pmsi: NotRequired[Pmsi]
    local_irb_vxlan_vtep: NotRequired[LocalVtep]
    rx_pathid: NotRequired[str]
    tx_pathid: NotRequired[str]
    updated: NotRequired[str]


class Route(TypedDict):
    """BGP route, advertisements, and paths in best-path index order."""

    version: NotRequired[int]
    paths_available: NotRequired[int]
    best_path: NotRequired[int]
    flag: NotRequired[str]
    not_advertised_to_any_peer: NotRequired[bool]
    advertised_to_update_groups: NotRequired[list[int]]
    paths: NotRequired[list[EvpnPath]]


class ShowBgpL2vpnEvpnEviRouteTypeResult(TypedDict):
    """Routes by BGP table and the complete printed EVPN prefix."""

    tables: dict[TableName, dict[DetailedRoute, Route]]


_ATTRIBUTES = (
    r"Community: (?P<community>.+)",
    r"Extended Community: (?P<extended_community>.+)",
    r"Originator: (?P<originator>\S+), Cluster list: (?P<cluster_list>.+)",
    r"rx pathid: (?P<rx_pathid>\S+), tx pathid: (?P<tx_pathid>\S+)",
    r"Updated on (?P<updated>.+)",
)
_PMSI = (
    r"PMSI Attribute: Flags:(?P<flags>\S+), Tunnel type:(?P<tunnel_type>.+?), "
    r"length (?P<length>\S+), vni:(?P<vni>\S+), "
    r"tunnel identifier: (?P<tunnel_identifier>.+)",
)
_SOURCE = re.compile(
    rf"(Local|[\d.{{}}(), ]+|{PLACEHOLDER})(?:, imported path from (\S+) \((.+)\))?"
)
_HOP = rf"(\S+)(?: \(metric {NUMBER}\))?(?: \(via (.+)\))? from (\S+) \((\S+)\)"


def _vtep(rows: MplsLines) -> LocalVtep:
    entry = LocalVtep()
    if vrf := rows.accept(rf"vrf:(.+), l3-vni:{NUMBER}"):
        if present(vrf[1]) and vrf[1] != "not found":
            entry["vrf"] = vrf[1]
        if vrf[2]:
            entry["l3_vni"] = int(vrf[2])
    if (mac := rows.accept(r"local router mac:(\S+)")) and present(mac[1]):
        entry["local_router_mac"] = mac[1]
    if (
        (port := rows.accept("core-irb interface:(.+)"))
        and present(port[1])
        and port[1] != "(not found)"
    ):
        entry["core_irb_interface"] = interface(port[1])
    if (ip := rows.accept(r"vtep-ip:(\S+)")) and present(ip[1]):
        entry["vtep_ip"] = ip[1]
    return entry


def _origin(row: str, entry: dict[str, object]) -> None:
    parts = row.removeprefix("Origin ").split(", ")
    if present(parts[0]):
        add(entry, "origin", parts[0], row)
    flags: list[str] = []
    for part in parts[1:]:
        key, _, value = part.partition(" ")
        if key in {"metric", "localpref", "weight"}:
            if not value or (present(value) and not value.isdecimal()):
                raise ValueError(f"Invalid BGP metric: {row}")
            if present(value):
                add(entry, key, int(value), row)
        elif present(part):
            flags.append(part)
    if flags:
        add(entry, "flags", flags, row)


def _attributes(rows: MplsLines, entry: dict[str, object]) -> None:
    while rows.line and not rows.line.startswith(
        ("BGP routing table entry for ", "Refresh Epoch ")
    ):
        if _SOURCE.fullmatch(rows.line):
            break
        row = rows.take(".+")[0]
        if row.startswith("Origin "):
            _origin(row, entry)
        elif row.startswith("PMSI Attribute:"):
            pmsi: dict[str, object] = {}
            read_fields(pmsi, row, _PMSI, {"length", "vni"})
            add(entry, "pmsi", pmsi, row)
        elif row == "Local irb vxlan vtep:":
            add(entry, "local_irb_vxlan_vtep", _vtep(rows), row)
        else:
            read_fields(entry, row, _ATTRIBUTES, set())


def _path(rows: MplsLines) -> EvpnPath:
    epoch = rows.accept(rf"Refresh Epoch {NUMBER}")
    source = rows.take(_SOURCE.pattern)
    hop = rows.take(_HOP)
    entry = EvpnPath(next_hop=hop[1], from_peer=hop[4], router_id=hop[5])
    if epoch and epoch[1]:
        entry["refresh_epoch"] = int(epoch[1])
    if present(source[1]):
        entry["as_path"] = source[1]
    if source[2]:
        entry["imported_from_prefix"] = source[2]
        entry["imported_from_scope"] = source[3]
    if hop[2]:
        entry["next_hop_metric"] = int(hop[2])
    if hop[3] and present(hop[3]):
        entry["via"] = hop[3]
    _attributes(rows, cast(dict[str, object], entry))
    return entry


def _route(rows: MplsLines, version: str | None) -> tuple[str, Route]:
    header = rows.take(rf"Paths: \({NUMBER} available, best #{NUMBER}, table (\S+)\)")
    entry = Route()
    if version:
        entry["version"] = int(version)
    if header[1]:
        entry["paths_available"] = int(header[1])
    if header[2]:
        entry["best_path"] = int(header[2])
    if (flag := rows.accept(r"Flag: (\S+)")) and present(flag[1]):
        entry["flag"] = flag[1]
    if rows.accept("Not advertised to any peer"):
        entry["not_advertised_to_any_peer"] = True
    elif rows.accept("Advertised to update-groups:"):
        groups = rows.take(r"\d+(?:\s+\d+)*")
        numbers = groups[0].split()
        while extra := rows.accept(r"\d+(?:\s+\d+)*"):
            numbers.extend(extra[0].split())
        entry["advertised_to_update_groups"] = [int(n) for n in numbers]
    while rows.line.startswith("Refresh Epoch ") or _SOURCE.fullmatch(rows.line):
        entry.setdefault("paths", []).append(_path(rows))
    return header[3], entry


@register(
    OS.CISCO_IOSXE,
    r"show bgp l2vpn evpn evi (?P<evi>\d+) route-type (?P<route_type>[^|\s]+)",
    doc_template="show bgp l2vpn evpn evi <evi> route-type <route-type>",
)
class ShowBgpL2vpnEvpnEviRouteTypeParser(
    BaseParser[
        ShowBgpL2vpnEvpnEviRouteTypeResult,
        "ShowBgpL2vpnEvpnEviRouteTypeResultWithNulls",
    ]
):
    """Parse BGP EVPN routes for an EVI and route type."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.BGP})

    @classmethod
    def parse(cls, output: str) -> ShowBgpL2vpnEvpnEviRouteTypeResult:
        """Read BGP EVPN routes for an EVI and route type."""
        rows = MplsLines(command_body(output, r"sh(?:ow)? bgp l2vpn evpn evi .+"))
        result = ShowBgpL2vpnEvpnEviRouteTypeResult(tables={})
        while rows.line:
            header = rows.take(rf"BGP routing table entry for (\S+), version {NUMBER}")
            table, route = _route(rows, header[2])
            add(result["tables"].setdefault(table, {}), header[1], route, header[0])
        if not result["tables"]:
            raise ValueError("No BGP EVPN routes")
        return result
