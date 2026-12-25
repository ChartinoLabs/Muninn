"""IOS-XR BGP instance advertised routes."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._bgp_instance import INSTANCE, INSTANCE_DOC, families, instances, totals
from ._cli_lines import Lines, check_new, placeholder, without_prompt
from ._mpls import IP_ADDRESS, IP_PREFIX
from .show_bgp_instance_all_summary import InstanceName
from .show_bgp_tables import NextHopAddress, RouteDistinguisher

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_instance_neighbors_advertised_routes import (
        ResultWithNulls,
    )

Network = Annotated[str, SchemaDoc("IP prefix or EVPN network.")]
Source = Annotated[str, SchemaDoc("Advertising peer or Local.")]


class Advertisement(TypedDict):
    """AS path and origin code for a single advertisement."""

    as_path: NotRequired[str]
    origin: NotRequired[str]


Routes = dict[Network, dict[NextHopAddress, dict[Source, Advertisement]]]


class Table(TypedDict, total=False):
    """Routes and totals for an address family."""

    routes: Routes
    route_distinguishers: dict[RouteDistinguisher, Routes]
    total_prefixes: int
    total_paths: int


class Instance(TypedDict):
    """Advertised routes for one BGP instance."""

    instance_id: int
    address_families: dict[AddressFamily, Table]


class Result(TypedDict):
    """Advertised routes grouped by instance name."""

    instances: dict[InstanceName, Instance]


def _attributes(value: str, line: str) -> Advertisement:
    if placeholder(value):
        return {}
    match = re.fullmatch(r"(\d+(?:\.\d+)?(?:\s+\d+(?:\.\d+)?)*)?\s*([^\d\s])", value)
    if not match:
        raise ValueError(line)
    entry = Advertisement(origin=match[2])
    if match[1]:
        entry["as_path"] = match[1]
    return entry


def _routes(lines: Lines) -> Routes:
    routes: Routes = {}
    while row := lines.take(rf"({IP_PREFIX}|(?:\[[^\]]+\])+/\d+)(?:\s+(.+))?"):
        # EVPN and long IPv6 networks can occupy a line by themselves.
        data = row[2] or lines.require(r".+")[0]
        path = re.fullmatch(rf"({IP_ADDRESS})\s+({IP_ADDRESS}|Local)\s+(\S.*)", data)
        if not path:
            raise ValueError(f"Invalid advertisement {row[0]} {data}")
        sources = routes.setdefault(row[1], {}).setdefault(path[1], {})
        check_new(sources, path[2], row[0])
        # IOS-XR appends the origin directly to the final AS number.
        sources[path[2]] = _attributes(path[3], data)
    if not routes:
        raise ValueError(lines.line or "Missing BGP advertisements")
    return routes


def _table(lines: Lines) -> Table:
    table: Table = {}
    if not lines.take(r"Network\s+Next Hop\s+From\s+AS Path"):
        return table
    while rd := lines.take(r"Route Distinguisher: (\S+)"):
        sections = table.setdefault("route_distinguishers", {})
        check_new(sections, rd[1], rd[0])
        sections[rd[1]] = _routes(lines)
    if "route_distinguishers" not in table:
        table["routes"] = _routes(lines)
    totals(lines, table)
    return table


@register(
    OS.CISCO_IOSXR,
    INSTANCE + rf" neighbors (?P<neighbor>{IP_ADDRESS}) advertised-routes",
    doc_template=INSTANCE_DOC + " neighbors <neighbor> advertised-routes",
)
class ShowBgpInstanceNeighborsAdvertisedRoutesParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read advertised routes in each family and route distinguisher."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Keep even the family headings that have no table."""
        lines = Lines(without_prompt(output))
        result = Result(instances={})
        for name, number in instances(lines):
            result["instances"][name] = Instance(
                instance_id=number,
                address_families={family: _table(lines) for family in families(lines)},
            )
        return result
