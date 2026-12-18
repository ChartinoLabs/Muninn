"""Parser for IOS-XR BGP address-family tables without a 'BGP VRF' header.

Covers 'show bgp vpnv4 unicast vrf <vrf>' and
'show bgp instance all vrf default ipv4 unicast'.
"""

import re
from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_bgp_vrf import (
    RouteEntry,
    _build_rd_entries,
    _extract_totals,
    _parse_header,
    _parse_route_lines,
    _split_rd_sections,
)
from muninn.registry import register
from muninn.tags import ParserTag


class TablePath(TypedDict):
    """Schema for one path to a network, in table order."""

    status_codes: str
    next_hop: str
    label: NotRequired[str]
    metric: NotRequired[int]
    locprf: NotRequired[int]
    weight: int
    as_path: NotRequired[str]
    origin: str


class TableRoute(TypedDict):
    """Schema for one network: its paths keyed by position, from 1."""

    paths: dict[str, TablePath]


class TableRouteDistinguisher(TypedDict):
    """Schema for one Route Distinguisher section."""

    rd_version: NotRequired[int]
    default_vrf: NotRequired[str]
    routes: dict[str, TableRoute]


class ShowBgpAddressFamilyTableResult(TypedDict):
    """Schema for an IOS-XR BGP address-family table."""

    instance: NotRequired[str]
    router_id: str
    local_as: str
    nsr_enabled: NotRequired[bool]
    table_state: NotRequired[str]
    table_id: NotRequired[str]
    rd_version: NotRequired[int]
    main_routing_table_version: int
    nsr_initial_initsync_version: NotRequired[str]
    nsr_issu_sync_group_versions: NotRequired[str]
    route_distinguishers: NotRequired[dict[str, TableRouteDistinguisher]]
    routes: NotRequired[dict[str, TableRoute]]
    total_prefixes: NotRequired[int]
    total_paths: NotRequired[int]


_INSTANCE_RE = re.compile(r"^BGP instance \d+: '(?P<name>[^']+)'$")
_COLUMNS_RE = re.compile(r"^Network\s+Next Hop\s+Metric\s+LocPrf\s+Weight\s+Path$")


def _apply_optional(
    result: ShowBgpAddressFamilyTableResult, header: dict[str, object]
) -> None:
    """Copy the optional header fields that the output carries."""
    if (nsr := header.get("nsr_enabled")) is not None:
        result["nsr_enabled"] = bool(nsr)
    if (state := header.get("table_state")) is not None:
        result["table_state"] = str(state)
    if (table_id := header.get("table_id")) is not None:
        result["table_id"] = str(table_id)
    if (rd_version := header.get("rd_version")) is not None:
        result["rd_version"] = int(str(rd_version))
    if (initsync := header.get("nsr_initial_initsync_version")) is not None:
        result["nsr_initial_initsync_version"] = str(initsync)
    if (issu := header.get("nsr_issu_sync_group_versions")) is not None:
        result["nsr_issu_sync_group_versions"] = str(issu)


def _by_network(rows: list[RouteEntry]) -> dict[str, TableRoute]:
    """Group table rows by network; a row without one continues the last."""
    routes: dict[str, TableRoute] = {}
    network = ""
    for row in rows:
        network = row.get("network") or network
        paths = routes.setdefault(network, {"paths": {}})["paths"]
        path: TablePath = {
            "status_codes": row["status_codes"],
            "next_hop": row["next_hop"],
            "weight": row["weight"],
            "origin": row["origin"],
        }
        if "label" in row:
            path["label"] = row["label"]
        if "metric" in row:
            path["metric"] = row["metric"]
        if "locprf" in row:
            path["locprf"] = row["locprf"]
        if "as_path" in row:
            path["as_path"] = row["as_path"]
        paths[str(len(paths) + 1)] = path
    return routes


def _route_distinguishers(
    rd_sections: list[tuple[str, str | None, int | None, list[str]]],
) -> dict[str, TableRouteDistinguisher]:
    """Build each Route Distinguisher section with its routes by network."""
    sections: dict[str, TableRouteDistinguisher] = {}
    for rd, entry in _build_rd_entries(rd_sections).items():
        section: TableRouteDistinguisher = {"routes": _by_network(entry["routes"])}
        if "rd_version" in entry:
            section["rd_version"] = entry["rd_version"]
        if "default_vrf" in entry:
            section["default_vrf"] = entry["default_vrf"]
        sections[rd] = section
    return sections


def _routes_before_rd(header_lines: list[str]) -> list[str]:
    """Return the route lines of a table that has no Route Distinguisher."""
    for index, line in enumerate(header_lines):
        if _COLUMNS_RE.match(line.strip()):
            return header_lines[index + 1 :]
    return []


@register(OS.CISCO_IOSXR, r"show bgp vpnv4 unicast vrf (?P<vrf>\S+)")
@register(OS.CISCO_IOSXR, "show bgp instance all vrf default ipv4 unicast")
class ShowBgpAddressFamilyTableParser(BaseParser[ShowBgpAddressFamilyTableResult]):
    """Parser for IOS-XR BGP tables printed without a 'BGP VRF' header.

    Parses the BGP process header (router ID, local AS, table state and
    versions), the instance name when the output names one, and the route
    entries keyed by network, each with its paths keyed by position from 1:
    under ``route_distinguishers`` when the table has RD sections (as for
    VPNv4 in a VRF), or under ``routes`` when it has none (as for IPv4
    unicast in the default VRF).
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAddressFamilyTableResult:
        """Parse an IOS-XR BGP address-family table.

        Args:
            output: Raw CLI output from command.

        Returns:
            The table header and its routes.

        Raises:
            ValueError: If the router ID, local AS or table version is missing.
        """
        raw_lines = output.splitlines()
        total_prefixes, total_paths = _extract_totals(raw_lines)
        header_lines, rd_sections = _split_rd_sections(raw_lines)
        header = _parse_header(header_lines)
        router_id = header.get("router_id")
        local_as = header.get("local_as")
        version = header.get("main_routing_table_version")
        if router_id is None or local_as is None or version is None:
            msg = "Missing BGP router identifier, local AS or table version"
            raise ValueError(msg)

        result: ShowBgpAddressFamilyTableResult = {
            "router_id": str(router_id),
            "local_as": str(local_as),
            "main_routing_table_version": int(str(version)),
        }
        for line in header_lines:
            if match := _INSTANCE_RE.match(line.strip()):
                result["instance"] = match["name"]
        _apply_optional(result, header)
        if rd_sections:
            result["route_distinguishers"] = _route_distinguishers(rd_sections)
        elif rows := _parse_route_lines(_routes_before_rd(header_lines)):
            result["routes"] = _by_network(rows)
        if total_prefixes is not None:
            result["total_prefixes"] = total_prefixes
        if total_paths is not None:
            result["total_paths"] = total_paths
        return result
