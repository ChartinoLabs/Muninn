"""Parser for 'show ip bgp detail' command on Arista EOS."""

import re
from ipaddress import IPv4Interface, ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.parsers.arista_eos.show_ip_bgp import _parse_local_as
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_ip_bgp_detail import (
        ShowIpBgpDetailResultWithNulls,
    )

BgpNetwork = Annotated[
    str, SchemaDoc("Advertised IPv4 network with or without a prefix length.")
]


class ContributingRoute(TypedDict):
    """Schema for a single contributing route under an aggregated path."""

    proto: str
    origin: str
    as_path: str
    communities: NotRequired[str]


class BgpPathEntry(TypedDict):
    """Schema for a single BGP path within a prefix."""

    as_path: str
    as_path_annotation: NotRequired[str]
    next_hop: str
    peer: str
    router_id: str
    origin: NotRequired[str]
    metric: NotRequired[int]
    local_preference: NotRequired[int]
    igp_metric: NotRequired[int]
    weight: NotRequired[int]
    received: NotRequired[str]
    flags: NotRequired[list[str]]
    best_path: NotRequired[bool]
    communities: NotRequired[str]
    extended_communities: NotRequired[str]
    large_communities: NotRequired[str]
    rx_path_id: NotRequired[str]
    rx_safi: NotRequired[str]
    contributing_route_count: NotRequired[int]
    contributing_routes: NotRequired[dict[BgpNetwork, ContributingRoute]]


class BgpPrefixEntry(TypedDict):
    """Schema for a single BGP prefix."""

    path_count: NotRequired[int]
    paths: Annotated[list[BgpPathEntry], SchemaDoc("BGP paths in printed order.")]


class BgpVrfEntry(TypedDict):
    """Schema for a single VRF in the BGP detail output."""

    router_id: NotRequired[str]
    local_as: NotRequired[int]
    local_as_asdot: NotRequired[str]
    prefixes: NotRequired[dict[BgpNetwork, BgpPrefixEntry]]


class ShowIpBgpDetailResult(TypedDict):
    """Schema for 'show ip bgp detail' parsed output on Arista EOS."""

    vrfs: dict[VrfName, BgpVrfEntry]


# --- Compiled regex patterns ---

_VRF_HEADER_RE = re.compile(
    r"^BGP routing table information for VRF\s+(?P<vrf>\S+)\s*$"
)
_ROUTER_ID_RE = re.compile(
    rf"^Router identifier\s+(?P<router_id>{IPV4_ADDRESS}),\s+"
    r"local AS number\s+(?P<local_as>\d+(?:\.\d+)?)\s*$"
)
_PREFIX_RE = re.compile(
    rf"^BGP routing table entry for\s+(?P<prefix>{IPV4_PREFIX}|{IPV4_ADDRESS})\s*$"
)
_PATHS_COUNT_RE = re.compile(r"^\s*Paths:\s+(?P<count>.+?)\s+available\s*$")
_ORIGIN_LINE_RE = re.compile(
    r"^\s+Origin\s+(?P<origin>\S+),\s+"
    r"metric\s+(?P<metric>[^,]+),\s+"
    r"localpref\s+(?P<local_preference>[^,]+),\s+"
    r"IGP metric\s+(?P<igp_metric>[^,]+),\s+"
    r"weight\s+(?P<weight>[^,]+),\s+"
    r"received\s+(?P<received>\S+)\s+ago,\s+"
    r"(?P<flags>.+?)\s*$"
)
_NEXT_HOP_RE = re.compile(
    r"^\s+(?P<next_hop>\S+)\s+from\s+(?P<peer>\S+)\s+"
    rf"\((?P<router_id>{IPV4_ADDRESS})\)\s*$"
)
_ATTRIBUTE_RE = re.compile(
    r"^\s+(?:Community:\s+(?P<communities>.+)"
    r"|Extended Community:\s+(?P<extended_communities>.+)"
    r"|Large Community:\s+(?P<large_communities>.+)"
    r"|Rx path id:\s+(?P<rx_path_id>\S+)"
    r"|Rx SAFI:\s+(?P<rx_safi>\S+))$"
)
_CONTRIBUTING_ROUTES_RE = re.compile(r"^\s+(\S+)\s+Contributing routes:$")
_CONTRIBUTING_ROUTE_RE = re.compile(
    rf"^\s{{8}}(?P<prefix>{IPV4_PREFIX}|{IPV4_ADDRESS})\s+"
    r"Proto:\s+(?P<proto>\S+)\s+"
    r"Origin:\s+(?P<origin>\S+)\s+"
    r"AS Path:\s+(?P<as_path>.+?)\s*$"
)
_CONTRIBUTING_ROUTE_COMMUNITY_RE = re.compile(
    r"^\s{10}Community:\s+(?P<communities>.+?)\s*$"
)
_ASN = r"\d+(?:\.\d+)?"
_AS_GROUP = rf"{_ASN}(?:[, ]+{_ASN})*"
_AS_SEGMENT = rf"(?:{_ASN}|\{{{_AS_GROUP}\}}|\({_AS_GROUP}\)|\[{_AS_GROUP}\])"
_AS_PATH_LINE_RE = re.compile(
    rf"^  (?P<as_path>Local|{_AS_SEGMENT}(?: +{_AS_SEGMENT})*?)"
    r"(?: +(?P<annotation>\(.+\)))?$"
)
# Keep only known labels and path rows before grouping by indentation.
# An unrelated line at any indent must not end a contributing route block.
_DETAIL_LABEL_RE = re.compile(
    r"^(?:BGP routing table (?:entry for|information for VRF)\b|"
    r"Router identifier\s+\S+,\s+local AS number\b|Paths:|Origin\s+\S+,|"
    r"(?:Extended |Large )?Community:|Rx (?:path id|SAFI):|\S+\s+Contributing routes:|"
    rf"\S+\s+Proto:|\S+\s+from\s+\S+\s+\({IPV4_ADDRESS}\))"
)


def _prefix(m: re.Match[str]) -> str:
    try:
        IPv4Interface(m["prefix"])
    except ValueError as exc:
        raise ValueError(f"Invalid BGP prefix: {m.string}") from exc
    return m["prefix"]


def _number(value: str, line: str) -> int | None:
    if not populated(value):
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid BGP number: {line}")
    return int(value)


def _router(vrf: BgpVrfEntry, router: re.Match[str]) -> None:
    vrf["router_id"] = router["router_id"]
    vrf["local_as"], asdot = _parse_local_as(router["local_as"])
    if asdot is not None:
        vrf["local_as_asdot"] = asdot


def _start_path(as_line: re.Match[str], hop: re.Match[str]) -> BgpPathEntry:
    """Validate both addresses independently and keep their original spelling."""
    try:
        ip_address(hop["next_hop"])
        ip_address(hop["peer"])
        ip_address(hop["router_id"])
    except ValueError as exc:
        raise ValueError(f"Invalid BGP next hop: {hop.string}") from exc
    path = BgpPathEntry(
        as_path=as_line["as_path"].strip(),
        next_hop=hop["next_hop"],
        peer=hop["peer"],
        router_id=hop["router_id"],
    )
    if as_line["annotation"]:
        path["as_path_annotation"] = as_line["annotation"]
    return path


def _origin(path: BgpPathEntry, m: re.Match[str]) -> None:
    if "flags" in path:
        raise ValueError(f"Duplicate BGP origin: {m.string}")
    flags = [flag.strip() for flag in m["flags"].split(",") if flag.strip()]
    path.update(flags=flags, best_path="best" in flags)
    for field in ("origin", "received"):
        if populated(m[field]):
            path[field] = m[field]
    for key in ("metric", "local_preference", "igp_metric", "weight"):
        if (value := _number(m[key], m.string)) is not None:
            path[key] = value


def _contributing_routes(
    path: BgpPathEntry, lines: list[str], start: int, count: str
) -> int:
    """Keep route communities scoped to the preceding contributing route."""
    routes: dict[str, ContributingRoute] = {}
    expected = _number(count, lines[start])
    route = None
    i = start + 1
    while i < len(lines) and lines[i].startswith("        "):
        line = lines[i]
        if m := _CONTRIBUTING_ROUTE_RE.fullmatch(line):
            prefix = _prefix(m)
            if prefix in routes:
                raise ValueError(f"Duplicate contributing route: {line}")
            route = ContributingRoute(
                proto=m["proto"], origin=m["origin"], as_path=m["as_path"]
            )
            routes[prefix] = route
        elif community := _CONTRIBUTING_ROUTE_COMMUNITY_RE.fullmatch(line):
            if route is None or "communities" in route:
                raise ValueError(f"Unexpected route community: {line}")
            if populated(community["communities"]):
                route["communities"] = community["communities"]
        else:
            raise ValueError(f"Invalid contributing route: {line}")
        i += 1
    if expected is not None:
        if len(routes) != expected:
            raise ValueError(f"Incorrect contributing route count: {lines[start]}")
        path["contributing_route_count"] = expected
    path["contributing_routes"] = routes
    return i


def _attributes(path: BgpPathEntry, lines: list[str], i: int) -> int:
    """Consume one path attribute or contributing route block."""
    line = lines[i]
    if origin := _ORIGIN_LINE_RE.fullmatch(line):
        _origin(path, origin)
    elif attr := _ATTRIBUTE_RE.fullmatch(line):
        if _CONTRIBUTING_ROUTE_COMMUNITY_RE.fullmatch(line):
            raise ValueError(f"Unexpected route community: {line}")
        if attr.lastgroup in path:
            raise ValueError(f"Duplicate BGP attribute: {line}")
        for field in (
            "communities",
            "extended_communities",
            "large_communities",
            "rx_path_id",
            "rx_safi",
        ):
            if populated(attr[field]):
                path[field] = attr[field]
    elif count := _CONTRIBUTING_ROUTES_RE.fullmatch(line):
        if "contributing_routes" in path:
            raise ValueError(f"Duplicate contributing routes: {line}")
        return _contributing_routes(path, lines, i, count[1])
    else:
        raise ValueError(f"Invalid BGP path attribute: {line}")
    return i + 1


def _parse_prefix(prefix: str, lines: list[str]) -> BgpPrefixEntry:
    """Only attach attributes once a path has both an AS line and a next hop."""
    entry = BgpPrefixEntry(paths=[])
    pending = None
    count_line = None
    i = 0
    while i < len(lines):
        line = lines[i]
        if count := _PATHS_COUNT_RE.fullmatch(line):
            if count_line or pending or entry["paths"]:
                raise ValueError(f"Unexpected BGP path count: {line}")
            count_line = count
        elif as_line := _AS_PATH_LINE_RE.fullmatch(line):
            if pending:
                raise ValueError(f"Missing next hop for BGP path: {pending.string}")
            pending = as_line
        elif hop := _NEXT_HOP_RE.fullmatch(line):
            if not pending:
                raise ValueError(f"Missing AS path before BGP next hop: {line}")
            entry["paths"].append(_start_path(pending, hop))
            pending = None
        elif entry["paths"] and not pending:
            i = _attributes(entry["paths"][-1], lines, i)
            continue
        else:
            raise ValueError(f"Unexpected BGP path data: {line}")
        i += 1
    _check_paths(prefix, entry, pending, count_line)
    return entry


def _check_paths(
    prefix: str,
    entry: BgpPrefixEntry,
    pending: re.Match[str] | None,
    count: re.Match[str] | None,
) -> None:
    if pending:
        raise ValueError(f"Missing next hop for BGP path: {pending.string}")
    if count and (value := _number(count["count"], count.string)) is not None:
        entry["path_count"] = value
    if not entry["paths"] and "path_count" not in entry:
        raise ValueError(f"Missing BGP paths for {prefix}")
    if "path_count" in entry and len(entry["paths"]) < entry["path_count"]:
        raise ValueError(
            f"Incomplete paths for {prefix}: Paths: {entry['path_count']} available, "
            f"parsed {len(entry['paths'])}"
        )


def _parse_vrf(lines: list[str]) -> BgpVrfEntry:
    """Keep each prefix's path count and attributes inside its block."""
    vrf = BgpVrfEntry()
    prefix = None
    rows: list[str] = []
    for line in lines:
        if match := _PREFIX_RE.fullmatch(line.strip()):
            if prefix:
                vrf["prefixes"][prefix] = _parse_prefix(prefix, rows)
            prefix = _prefix(match)
            if prefix in vrf.setdefault("prefixes", {}):
                raise ValueError(f"Duplicate BGP prefix: {line}")
            rows = []
        elif router := _ROUTER_ID_RE.fullmatch(line.strip()):
            if prefix or "router_id" in vrf:
                raise ValueError(f"Unexpected BGP router identifier: {line}")
            _router(vrf, router)
        elif prefix:
            rows.append(line)
        else:
            raise ValueError(f"Missing BGP prefix before: {line}")
    if prefix:
        vrf["prefixes"][prefix] = _parse_prefix(prefix, rows)
    return vrf


@register(OS.ARISTA_EOS, "show ip bgp detail")
class ShowIpBgpDetailParser(
    BaseParser["ShowIpBgpDetailResult", "ShowIpBgpDetailResultWithNulls"]
):
    """Parser for 'show ip bgp detail' command on Arista EOS.

    Parses BGP routing table detail output including paths, AS paths,
    communities, and path attributes across multiple VRFs.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpDetailResult:
        """Parse 'show ip bgp detail' output on Arista EOS.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed BGP detail data keyed by VRF and prefix.

        Raises:
            ValueError: If no VRF data found in output.
        """
        sections: dict[str, list[str]] = {}
        rows = None
        for line in cli_lines(output, cls.command):
            if match := _VRF_HEADER_RE.fullmatch(line.strip()):
                if match["vrf"] in sections:
                    raise ValueError(f"Duplicate BGP VRF: {line}")
                rows = sections[match["vrf"]] = []
            elif _DETAIL_LABEL_RE.match(line.strip()) or _AS_PATH_LINE_RE.match(line):
                if rows is None:
                    raise ValueError(f"Missing BGP VRF before: {line}")
                rows.append(line)
        vrfs = {name: _parse_vrf(lines) for name, lines in sections.items()}
        if not any("prefixes" in vrf for vrf in vrfs.values()):
            raise ValueError("No VRF data found in 'show ip bgp detail' output")
        return {"vrfs": vrfs}
