"""Parse 'show ip mroute detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._mroute import (
    ROUTE,
    Forwarding,
    RouteTotals,
    Source,
    outgoing,
    totals,
)
from muninn.parsers.nxos._multicast import (
    COUNT,
    DECIMAL,
    blocks,
    fields,
    insert,
    interface,
    present,
    vrf_blocks,
)
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_mroute_detail import (
        ShowIpMrouteDetailResultWithNulls,
    )

Protocol = Annotated[str, SchemaDoc("Multicast routing protocol name.")]


class RouteDetail(Forwarding):
    """Detailed route status, traffic statistics, and interface list."""

    protocols: dict[Protocol, int]
    data_created: NotRequired[str]
    packets: NotRequired[int]
    bytes: NotRequired[int]
    bit_rate_bps: NotRequired[float]
    flow_status: NotRequired[str]
    incoming_interface_uptime: NotRequired[str]


class DetailVrf(RouteTotals):
    """Detailed multicast routes in a VRF."""

    routes: dict[Prefix, dict[Source, RouteDetail]]


class ShowIpMrouteDetailResult(TypedDict):
    """Detailed multicast routes by VRF."""

    vrfs: dict[VrfName, DetailVrf]


_STATS = re.compile(rf"Stats: ({COUNT})/({COUNT}) \[Packets/Bytes\], ({DECIMAL})\s+bps")
_DETAILS = (
    re.compile(r"Data Created: (?P<data_created>.+)"),
    re.compile(r"Stats: (?P<flow_status>[^/]+)"),
    re.compile(
        r"Incoming interface: (?P<incoming_interface>\S+), "
        r"uptime: (?P<incoming_interface_uptime>[^,\s]+)"
        r"(?:, (?P<incoming_interface_flags>.+))?"
    ),
)


def _detail(entry: RouteDetail, line: str) -> None:
    if m := _STATS.fullmatch(line):
        if entry.keys() & {"packets", "bytes", "bit_rate_bps"}:
            raise ValueError(f"Duplicate traffic statistics: {line}")
        if present(m[1]):
            entry["packets"] = int(m[1])
        if present(m[2]):
            entry["bytes"] = int(m[2])
        if present(m[3]):
            entry["bit_rate_bps"] = float(m[3])
    elif not fields(cast(dict[str, object], entry), line, _DETAILS):
        raise ValueError(f"Invalid multicast route detail: {line}")


def _route(header: re.Match[str], body: list[str]) -> RouteDetail:
    entry: RouteDetail = {"protocols": {}}
    for token in header["protocols"].split():
        if not (m := re.fullmatch(rf"([^()]+)\(({COUNT})\)", token)):
            raise ValueError(f"Invalid protocol count: {header[0]}")
        if present(m[2]):
            insert(entry["protocols"], m[1], int(m[2]), header[0])
    if present(header["mode"]):
        entry["mode"] = header["mode"]
    if present(header["uptime"]):
        entry["uptime"] = header["uptime"]
    for index, line in enumerate(body):
        if line.startswith("Outgoing interface list:"):
            outgoing(entry, body[index:])
            break
        _detail(entry, line)
    if "incoming_interface" in entry:
        entry["incoming_interface"] = interface(entry["incoming_interface"])
    return entry


@register(OS.CISCO_NXOS, "show ip mroute detail")
class ShowIpMrouteDetailParser(
    BaseParser[ShowIpMrouteDetailResult, "ShowIpMrouteDetailResultWithNulls"]
):
    """Parse 'show ip mroute detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteDetailResult:
        """Parse 'show ip mroute detail' output."""
        vrfs: dict[str, DetailVrf] = {}
        for name, rows in vrf_blocks(output, "IP Multicast Routing Table"):
            start = next(
                (i for i, line in enumerate(rows) if line.startswith("(")), len(rows)
            )
            vrf: DetailVrf = {**totals(rows[:start]), "routes": {}}
            insert(vrfs, name, vrf, name)
            for header, body in blocks(rows[start:], ROUTE):
                entries = vrf["routes"].setdefault(header["group"], {})
                insert(entries, header["source"], _route(header, body), header[0])
        if not vrfs:
            raise ValueError("No multicast route details")
        return {"vrfs": vrfs}
