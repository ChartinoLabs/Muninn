"""Parse HP ProCurve 'show ip route' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import lines, number, table
from muninn.patterns import IPV4_PREFIX_RE
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_ip_route import ShowIpRouteResultWithNulls


class Route(TypedDict, total=False):
    """One path, including connected routes that omit the gateway."""

    gateway: str
    vlan: int
    type: Required[str]
    sub_type: str
    metric: int
    distance: int


class ShowIpRouteResult(TypedDict):
    """Paths by destination prefix."""

    routes: dict[Prefix, list[Route]]


_HEADER = "Destination Gateway VLAN Type Sub-Type Metric Dist."


def _path(row: str, cells: list[str]) -> Route:
    gateway, vlan, kind, subtype, metric, distance = cells
    if not populated(kind):
        raise ValueError(f"Missing route type: {row}")
    path = Route(type=kind)
    if populated(gateway):
        path["gateway"] = gateway
    if populated(vlan):
        path["vlan"] = number(vlan, row)
    if populated(subtype):
        path["sub_type"] = subtype
    if populated(metric):
        path["metric"] = number(metric, row)
    if populated(distance):
        path["distance"] = number(distance, row)
    return path


@register(OS.HP_PROCURVE, "show ip route")
class ShowIpRouteParser(BaseParser[ShowIpRouteResult, "ShowIpRouteResultWithNulls"]):
    """Parse 'show ip route'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteResult:
        """Read the output of 'show ip route'."""
        rows = lines(output, cls.command, "IP Route Entries")
        result = ShowIpRouteResult(routes={})
        for row, cells in table(rows, _HEADER):
            if not IPV4_PREFIX_RE.fullmatch(cells[0]):
                raise ValueError(f"Invalid destination: {row}")
            path = _path(row, cells[1:])
            paths = result["routes"].setdefault(cells[0], [])
            if path in paths:
                raise ValueError(f"Duplicate path: {row}")
            paths.append(path)
        return result
