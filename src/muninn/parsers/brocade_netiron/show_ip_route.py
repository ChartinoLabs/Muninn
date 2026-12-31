"""Parse Brocade NetIron 'show ip route' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    cells,
    columns,
    heading,
    insert,
    lines,
    match,
    pair,
    port,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_ip_route import (
        ShowIpRouteResultWithNulls,
    )


Gateway = Annotated[str, SchemaDoc("Gateway address or direct route designation.")]


class Path(TypedDict, total=False):
    """Route attributes for one gateway and outbound port."""

    distance: int
    metric: int
    type: str
    uptime: str
    source_vrf: str


class Route(TypedDict):
    """Numbered destination and its equal-cost paths."""

    index: int
    gateways: dict[Gateway, dict[InterfaceName, Path]]


class ShowIpRouteResult(TypedDict):
    """Routing table keyed by destination prefix."""

    total_routes: NotRequired[int]
    routes: dict[Prefix, Route]


_PATH = (
    rf"(?:(\d+)\s+)?({IPV4_PREFIX})\s+(\S+)\s+([A-Za-z]+\s*\d+(?:/\d+)?)"
    r"\s+(\S+)\s+(\S+)\s+(\S+)"
)


def _rows(rows: list[str]) -> list[str]:
    # The final src-vrf column can wrap onto its own line.
    data = []
    for row in rows:
        if data and len(row.split()) == 1 and re.fullmatch(_PATH, data[-1]):
            data[-1] += " " + row
        else:
            data.append(row)
    return data


def _route(routes: dict[str, Route], row: str, previous: str | None) -> str:
    found = match(_PATH + r"(?:\s+(\S+))?", row)
    index, prefix, gateway, name = found.groups()[:4]
    cost, kind, uptime, vrf = columns(row, found.start(5), (0, 14, 19, 26))
    if index:
        insert(routes, prefix, Route(index=int(index), gateways={}), row)
    elif prefix != previous:
        raise ValueError(f"Orphan route path: {row}")
    if not populated(gateway):
        raise ValueError(f"Missing gateway: {row}")
    distance, metric = pair(cost, row)
    values = (distance, metric, kind, uptime, vrf)
    path = cast(
        Path,
        cells(
            row,
            ("distance", "metric", "type", "uptime", "source_vrf"),
            values,
            numbers=("distance", "metric"),
        ),
    )
    insert(routes[prefix]["gateways"].setdefault(gateway, {}), port(name), path, row)
    return prefix


@register(OS.BROCADE_NETIRON, "show ip route")
class ShowIpRouteParser(BaseParser[ShowIpRouteResult, "ShowIpRouteResultWithNulls"]):
    """Parse 'show ip route'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteResult:
        """Parse the output of 'show ip route'."""
        rows = lines(output, cls.command)
        total = match(rf"Total number of IP routes:\s*(\d+|{MISSING})", rows[0])
        result = ShowIpRouteResult(routes={})
        if populated(total[1]):
            result["total_routes"] = int(total[1])
        offset = 1
        while offset < len(rows) and re.fullmatch(r"\S+\s+Codes - .+", rows[offset]):
            offset += 1
        data = heading(
            rows[offset:], "Destination Gateway Port Cost Type Uptime src-vrf"
        )
        previous = None
        for row in _rows(data):
            previous = _route(result["routes"], row, previous)
        return result
