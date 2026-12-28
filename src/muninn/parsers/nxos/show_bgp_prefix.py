"""Parse NX-OS 'show bgp unicast prefix and EVPN route-type' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._bgp import vrf_sections
from ._tables import NUMBER, blocks, check_new, fields, insert, present, wrapped
from .show_ip_bgp import Network, RouteDistinguisher

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_prefix import ShowBgpPrefixResultWithNulls


PathId = Annotated[str, SchemaDoc("Advertised path ID.")]


class BgpPath(TypedDict, total=False):
    """Attributes and advertisements for one path ID."""

    path_type: str
    status: str
    imported_from: str
    imported_vrf: str
    gateway_ip: str
    as_path: str
    path_source: str
    next_hop: str
    metric: int | str
    source_id: str
    peer_id: str
    origin: str
    med: int
    local_preference: int
    weight: int
    received_label: int
    extended_communities: list[str]
    originator_id: str
    cluster_list: list[str]
    advertised_to: list[str]


class BgpPrefix(TypedDict):
    """Prefix summary and paths indexed by the printed ID."""

    version: NotRequired[int]
    available_paths: NotRequired[int]
    best_path: NotRequired[int]
    flags: NotRequired[str]
    flags_high32: NotRequired[str]
    flag_descriptions: NotRequired[str]
    paths: NotRequired[dict[PathId, BgpPath]]


class EvpnRoutes(TypedDict):
    """EVPN routes under a route distinguisher."""

    l3vni: NotRequired[int]
    prefixes: dict[Network, BgpPrefix]


class BgpFamily(TypedDict, total=False):
    """Direct unicast prefixes or EVPN route distinguishers."""

    prefixes: dict[Network, BgpPrefix]
    route_distinguishers: dict[RouteDistinguisher, EvpnRoutes]


class BgpVrf(TypedDict):
    """Detailed route tables by address family."""

    address_families: dict[AddressFamily, BgpFamily]


class ShowBgpPrefixResult(TypedDict):
    """Unicast and EVPN route details."""

    vrfs: dict[VrfName, BgpVrf]


_SUMMARY = (
    rf"Paths: \((?P<available_paths>{NUMBER}) available, "
    rf"best #(?P<best_path>{NUMBER})\)",
    r"Flags: \((?P<flags>\S+)\)(?: \(high32 (?P<flags_high32>\S+)\))? "
    r"(?P<flag_descriptions>.+)",
)
_ATTRIBUTES = (
    r"Path type: (?P<path_type>[^,]+)(?:, (?P<status>.+))?",
    r"Imported from (?P<imported_from>\S+)(?: \(VRF (?P<imported_vrf>\S+)\))?",
    r"Gateway IP: (?P<gateway_ip>\S+)",
    r"AS-Path: (?P<as_path>.+?) *, path sourced (?P<path_source>.+)",
    r"(?P<next_hop>\S+) \(metric (?P<metric>\S+)\) from (?P<source_id>\S+) "
    r"\((?P<peer_id>\S+)\)",
    rf"Origin (?P<origin>[^,]+), MED (?P<med>{NUMBER}), "
    rf"localpref (?P<local_preference>{NUMBER}), weight (?P<weight>{NUMBER})",
    rf"Received label (?P<received_label>{NUMBER})",
)
_NUMBERS = {"metric", "med", "local_preference", "weight", "received_label"}
_PATH = (
    r"Advertised path-id (\d+)|Path-id (\d+) "
    r"(advertised to peers:|not advertised to any peer)"
)
_PREFIX = rf"BGP routing table entry for (\S+), version ({NUMBER})"
_RD = rf"Route Distinguisher: (\S+) \(L3VNI ({NUMBER})\)"


_ORIGINATOR = r"Originator: (\S+) Cluster list: (.+)"
_WRAPPABLE = "|".join((_PREFIX, _RD, _ATTRIBUTES[1], _ATTRIBUTES[4], _ORIGINATOR))


def _communities(line: str) -> list[str]:
    # Router MAC has a space in its name. Other communities occupy one token.
    values = re.findall(r"(?:Router MAC|\S+?):\S+", line)
    if not values or " ".join(values) != line:
        raise ValueError(f"Invalid extended community: {line}")
    return values


def _path(rows: list[str]) -> BgpPath:
    path = BgpPath()
    communities = False
    for row in rows:
        if row.startswith("Extcommunity:"):
            check_new(path, "extended_communities", row)
            communities = True
            value = row.removeprefix("Extcommunity:").strip()
            path["extended_communities"] = _communities(value) if value else []
        elif match := re.fullmatch(_ORIGINATOR, row):
            check_new(path, "originator_id", row)
            check_new(path, "cluster_list", row)
            if present(match[1]):
                path["originator_id"] = match[1]
            if present(match[2]):
                path["cluster_list"] = match[2].split()
            communities = False
        elif fields(row, _ATTRIBUTES, path, _NUMBERS):
            communities = False
        elif communities:
            path["extended_communities"].extend(_communities(row))
        else:
            raise ValueError(f"Invalid BGP path attribute: {row}")
    return path


def _advertisement(
    paths: dict[str, BgpPath], header: re.Match[str], rows: list[str]
) -> None:
    if header[2] not in paths:
        raise ValueError(f"Unknown path ID: {header[0]}")
    path = paths[header[2]]
    check_new(path, "advertised_to", header[0])
    if header[3] == "not advertised to any peer" and rows:
        raise ValueError(f"Unexpected peer: {rows[0]}")
    peers: list[str] = []
    for row in rows:
        for peer in row.split():
            if not re.fullmatch(r"[\da-fA-F]*[.:][\da-fA-F:.]+", peer):
                raise ValueError(f"Invalid advertised peer: {row}")
            if peer in peers:
                raise ValueError(f"Duplicate advertised peer: {row}")
            peers.append(peer)
    path["advertised_to"] = peers


def _prefix(version: str, rows: list[str]) -> BgpPrefix:
    entry = BgpPrefix()
    if present(version):
        entry["version"] = int(version)
    while rows and fields(rows[0], _SUMMARY, entry, {"available_paths", "best_path"}):
        rows.pop(0)
    if rows:
        paths: dict[str, BgpPath] = {}
        for header, body in blocks(rows, _PATH):
            if header[1]:
                insert(paths, header[1], _path(body))
            else:
                _advertisement(paths, header, body)
        entry["paths"] = paths
    return entry


def _prefixes(rows: list[str]) -> dict[str, BgpPrefix]:
    prefixes: dict[str, BgpPrefix] = {}
    for header, body in blocks(rows, _PREFIX):
        insert(prefixes, header[1], _prefix(header[2], body))
    return prefixes


def _family(rows: list[str]) -> BgpFamily:
    if rows and rows[0].startswith("Route Distinguisher:"):
        rds: dict[str, EvpnRoutes] = {}
        for header, body in blocks(rows, _RD):
            routes = EvpnRoutes(prefixes=_prefixes(body))
            if present(header[2]):
                routes["l3vni"] = int(header[2])
            insert(rds, header[1], routes)
        return {"route_distinguishers": rds}
    return {"prefixes": _prefixes(rows)}


@register(
    OS.CISCO_NXOS,
    r"show bgp l2vpn evpn route-type (?P<route_type>\d+) vrf "
    r"(?P<vrf>(?!(?:all|summary|interface|vrf|detail)$)[^\s|]+)",
    doc_template="show bgp l2vpn evpn route-type <route-type> vrf <vrf>",
)
@register(
    OS.CISCO_NXOS,
    r"show bgp l2vpn evpn route-type (?P<route_type>\d+)",
    doc_template="show bgp l2vpn evpn route-type <route-type>",
)
@register(
    OS.CISCO_NXOS,
    rf"show bgp ipv4 unicast (?P<prefix>{IPV4_PREFIX})",
    doc_template="show bgp ipv4 unicast <prefix>",
)
@register(
    OS.CISCO_NXOS,
    r"show bgp ipv6 unicast (?P<prefix>[\da-fA-F]*:[\da-fA-F:.]+/\d+)",
    doc_template="show bgp ipv6 unicast <prefix>",
)
class ShowBgpPrefixParser(
    BaseParser[ShowBgpPrefixResult, "ShowBgpPrefixResultWithNulls"]
):
    """Parse show bgp unicast prefix and EVPN route-type on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBgpPrefixResult:
        """Parse the CLI output."""
        vrfs: dict[str, BgpVrf] = {}
        for vrf, family, rows in vrf_sections(output):
            tables = vrfs.setdefault(vrf, {"address_families": {}})["address_families"]
            normalized = (" ".join(row.split()) for row in rows)
            insert(tables, family, _family(list(wrapped(normalized, _WRAPPABLE))))
        if not vrfs:
            raise ValueError("Missing BGP routing table")
        return {"vrfs": vrfs}
