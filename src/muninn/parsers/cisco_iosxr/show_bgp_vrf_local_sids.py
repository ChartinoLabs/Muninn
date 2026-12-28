"""Parse IOS-XR show bgp vrf <vrf> <address-family> unicast local-sids output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields
from ._igp_lines import MISSING, Lines
from .show_bgp_vrf import RouteDistinguisher

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_vrf_local_sids import (
        ShowBgpVrfLocalSidsResultWithNulls,
    )


class SidPath(TypedDict):
    """One path, including an explicit NO SRv6 Sid indication."""

    status_codes: NotRequired[str]
    local_sid: NotRequired[str]
    alloc_mode: NotRequired[str]
    locator: NotRequired[str]


class SidTable(TypedDict):
    """Paths by network in printed order."""

    default_vrf: NotRequired[str]
    routes: dict[Prefix, list[SidPath]]


class Vrf(TypedDict, total=False):
    """VRF and BGP synchronization state, local SIDs, and totals."""

    state: str
    rd: str
    vrf_id: str
    router_id: str
    local_as: str
    non_stop_routing: str
    table_state: str
    table_id: str
    rd_version: int
    main_routing_table_version: int
    nsr_initial_initsync_version: str
    nsr_issu_sync_group_versions: str
    route_distinguishers: dict[RouteDistinguisher, SidTable]
    total_prefixes: int
    total_paths: int


class ShowBgpVrfLocalSidsResult(TypedDict):
    """Local SID tables grouped by VRF."""

    vrfs: dict[VrfName, Vrf]


_HEADER = (
    r"BGP Route Distinguisher: (?P<rd>\S+)",
    r"VRF ID: (?P<vrf_id>\S+)",
    r"BGP router identifier (?P<router_id>\S+), local AS number (?P<local_as>\S+)",
    r"Non-stop routing is (?P<non_stop_routing>.+)",
    r"BGP table state: (?P<table_state>.+)",
    r"Table ID: (?P<table_id>\S+)\s+RD version: (?P<n_rd_version>\S+)",
    r"BGP main routing table version (?P<n_main_routing_table_version>\S+)",
    r"BGP NSR Initial initsync version (?P<nsr_initial_initsync_version>.+)",
    r"BGP NSR/ISSU Sync-Group versions (?P<nsr_issu_sync_group_versions>.+)",
)


def _header(lines: Lines) -> tuple[str, Vrf, int]:
    m = lines.require(r"BGP VRF (\S+), state: (.+)")
    vrf = Vrf()
    if populated(m[2]):
        vrf["state"] = m[2]
    while lines.line and fields(vrf, lines.line, _HEADER):
        lines.require(".+")
    lines.take("Status codes: .+")
    lines.take("i - internal,.+")
    lines.take("Origin codes: .+")
    heading = lines.require(r"Network\s+Local Sid\s+Alloc mode\s+Locator")[0]
    return m[1], vrf, heading.index("Locator") - heading.index("Local Sid")


def _path(status: str, values: str, locator: int, row: str) -> SidPath:
    path = SidPath()
    if populated(status):
        path["status_codes"] = status
    m = re.fullmatch(
        rf"(NO SRv6 Sid|[\da-fA-F]*:[\da-fA-F:]+|{MISSING})"
        r"(?:\s+(\S+))?(?:\s+(\S+))?",
        values,
    )
    if not m:
        raise ValueError(f"Invalid SID path: {row} {values}")
    if populated(m[1]):
        path["local_sid"] = m[1]
    mode, name = m[2], m[3]
    if name is None and m.start(2) >= locator:
        mode, name = None, mode
    if populated(mode):
        path["alloc_mode"] = mode
    if populated(name):
        path["locator"] = name
    return path


def _table(lines: Lines, locator: int) -> SidTable:
    table = SidTable(routes={})
    network = ""
    while lines.line and not lines.line.startswith(
        ("Processed ", "Route Distinguisher:", "BGP VRF ")
    ):
        # The first three cells are flags. A leading blank is significant.
        row = " " * lines.indent + lines.require(r".+")[0]
        status, values = row[:3].strip(), row[3:].strip()
        if prefix := re.fullmatch(r"([\da-fA-F:.]+/\d+)(?:\s+(.+))?", values):
            network = prefix[1]
            check_new(table["routes"], network, row)
            values = prefix[2] or lines.require(r".+")[0]
        if not network:
            raise ValueError(row)
        table["routes"].setdefault(network, []).append(
            _path(status, values, locator, row)
        )
    if not table["routes"]:
        raise ValueError("Missing local SID paths")
    return table


def _vrf(lines: Lines) -> tuple[str, Vrf]:
    name, vrf, locator = _header(lines)
    tables: dict[str, SidTable] = {}
    while m := lines.take(r"Route Distinguisher: (\S+) \(default for vrf (\S+)\)"):
        check_new(tables, m[1], m[0])
        table = _table(lines, locator)
        table["default_vrf"] = m[2]
        tables[m[1]] = table
    if not tables:
        raise ValueError(lines.line or "Missing route distinguisher")
    vrf["route_distinguishers"] = tables
    if lines.line.startswith("Processed "):
        row = lines.require(".+")[0]
        if not fields(
            vrf,
            row,
            (
                r"Processed (?P<n_total_prefixes>\S+) prefixes, "
                r"(?P<n_total_paths>\S+) paths",
            ),
        ):
            raise ValueError(row)
    return name, vrf


@register(
    OS.CISCO_IOSXR,
    r"show bgp vrf "
    r"(?P<vrf>(?!(?:all|vrf|interface|detail|summary) )[^\s|]+) "
    r"(?P<address_family>ipv[46]) unicast local-sids",
    doc_template="show bgp vrf <vrf> <address-family> unicast local-sids",
)
class ShowBgpVrfLocalSidsParser(
    BaseParser[ShowBgpVrfLocalSidsResult, "ShowBgpVrfLocalSidsResultWithNulls"]
):
    """Parse show bgp vrf <vrf> <address-family> unicast local-sids on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBgpVrfLocalSidsResult:
        """Read the CLI output."""
        lines = Lines(output)
        vrfs: dict[str, Vrf] = {}
        while lines.line:
            heading = lines.line
            name, vrf = _vrf(lines)
            check_new(vrfs, name, heading)
            vrfs[name] = vrf
        if not vrfs:
            raise ValueError("Missing BGP VRF")
        return {"vrfs": vrfs}
