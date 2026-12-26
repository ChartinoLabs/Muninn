"""IOS-XR received BGP routes by instance, VRF, and route distinguisher."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._bgp_instance import instances, totals
from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines
from ._mpls import IP_ADDRESS
from .show_bgp import Routes, TableHeader, read_routes, route_columns, table_header
from .show_bgp_instance_all_summary import InstanceName
from .show_bgp_tables import RouteDistinguisher

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_instance_neighbors_received_routes import (
        ResultWithNulls,
    )


class Section(TypedDict):
    """Routes under a route distinguisher."""

    default_for_vrf: NotRequired[str]
    version: NotRequired[int]
    routes: Routes


class Vrf(TableHeader):
    """VRF metadata and received paths."""

    state: NotRequired[str]
    route_distinguisher: NotRequired[str]
    vrf_id: NotRequired[str]
    route_distinguishers: dict[RouteDistinguisher, Section]


class Instance(TypedDict):
    """VRFs in an instance."""

    instance_id: int
    vrfs: dict[VrfName, Vrf]


class Result(TypedDict):
    """Received routes by BGP instance."""

    instances: dict[InstanceName, Instance]


def _sections(lines: Lines) -> dict[str, Section]:
    column = route_columns(lines)
    sections: dict[str, Section] = {}
    while m := lines.take(r"Route Distinguisher: (\S+)(?: \(default for vrf (\S+)\))?"):
        check_new(sections, m[1], m[0])
        version = lines.take(rf"Route Distinguisher Version: {NUMBER}")
        section = Section(routes=read_routes(lines, column))
        if m[2] and not placeholder(m[2]):
            section["default_for_vrf"] = m[2]
        if version and version[1].isdigit():
            section["version"] = int(version[1])
        sections[m[1]] = section
    if not sections:
        raise ValueError(lines.line or "Missing route distinguisher")
    return sections


def _vrfs(lines: Lines) -> dict[str, Vrf]:
    vrfs: dict[str, Vrf] = {}
    while m := lines.take(r"BGP VRF (\S+), state: (.+)"):
        check_new(vrfs, m[1], m[0])
        rd = lines.take(r"BGP Route Distinguisher: (\S+)")
        vrf_id = lines.take(r"VRF ID: (\S+)")
        header = table_header(lines)
        entry = Vrf(**header, route_distinguishers=_sections(lines))
        if not placeholder(m[2]):
            entry["state"] = m[2]
        if rd and not placeholder(rd[1]):
            entry["route_distinguisher"] = rd[1]
        if vrf_id and not placeholder(vrf_id[1]):
            entry["vrf_id"] = vrf_id[1]
        totals(lines, entry)
        vrfs[m[1]] = entry
    if not vrfs:
        raise ValueError(lines.line or "Missing BGP VRF")
    return vrfs


@register(
    OS.CISCO_IOSXR,
    r"show bgp instance (?P<instance>[^\s|]+) vrf (?P<vrf>[^\s|]+) "
    r"(?P<address_family>[\w-]+(?: [\w-]+)?) "
    rf"neighbors (?P<neighbor>{IP_ADDRESS}) received routes",
    doc_template=(
        "show bgp instance <instance> vrf <vrf> "
        "<address-family> neighbors <neighbor> received routes"
    ),
)
class ShowBgpInstanceNeighborsReceivedRoutesParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read received BGP routes by instance, VRF, and route distinguisher."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(instances={})
        for name, number in instances(lines):
            result["instances"][name] = Instance(instance_id=number, vrfs=_vrfs(lines))
        return result
