"""Parse IOS-XE show otv route output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, blocks, cli_lines, counter_value, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_otv_route import ShowOtvRouteResultWithNulls


Instance = Annotated[str, SchemaDoc("OTV route instance.")]
BridgeDomain = Annotated[str, SchemaDoc("Bridge domain number.")]
MacAddress = Annotated[str, SchemaDoc("Unicast MAC address.")]


class MacRoute(TypedDict, total=False):
    """Route owner, administrative distance and next hop information."""

    admin_distance: int
    owner: str
    interface: str
    service_instance: int
    next_hop: str


class OverlayRoutes(TypedDict):
    """Unicast routes by instance, VLAN, bridge domain and MAC address."""

    instances: dict[
        Instance, dict[VlanId, dict[BridgeDomain, dict[MacAddress, MacRoute]]]
    ]
    unicast_routes_displayed: NotRequired[int]


class ShowOtvRouteResult(TypedDict):
    """Unicast MAC tables by overlay and the reported total."""

    overlays: dict[InterfaceName, OverlayRoutes]
    total_unicast_routes_displayed: NotRequired[int]


_CODES = "Codes: BD - Bridge-Domain, AD - Admin-Distance, SI - Service Instance"
_HEADER = "Inst VLAN BD MAC Address AD Owner Next Hops(s)"
_TABLE = r"OTV Unicast MAC Routing Table for (\S+)"
_TOTAL = re.compile(rf"({NUMBER}) Total Unicast Routes Displayed")
_COUNT = re.compile(rf"({NUMBER}) unicast routes displayed in (\S+)")
_ROW = re.compile(
    rf"(\d+)\s+(\d+)\s+(\d+)\s+({MAC_ADDRESS})\s+({CELL})\s+"
    # Owners such as "BD Eng" contain spaces. Commas and colons belong to the hop.
    rf"([^,:\s]+(?: [^,:\s]+)*?)\s+"
    rf"(?:({INTERFACE_NAME}):SI({NUMBER})|({INTERFACE_NAME}),\s+({IPV4_ADDRESS}|{PLACEHOLDER})"
    rf"|({PLACEHOLDER}|[^,:\s]+))"
)


def _route_row(row: str) -> re.Match[str] | None:
    # AD, Owner and Next Hops start at columns 32, 38 and 45. In particular,
    # "BD Eng" is one owner even when there is no next hop.
    if (
        len(row) >= 32
        and row[31].isspace()
        and not row[37:38].strip()
        and not row[44:45].strip()
    ):
        cells = (row[32:38], row[38:45], row[45:])
        row = row[:32] + " ".join(cell.strip() or "-" for cell in cells)
    return _ROW.fullmatch(row)


def _route(match: re.Match[str]) -> MacRoute:
    entry = MacRoute()
    if (ad := counter_value(match[5], match[0])) is not None:
        entry["admin_distance"] = ad
    if not is_placeholder(match[6]):
        entry["owner"] = match[6]
    if interface := match[7] or match[9]:
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if match[8] and match[8].isdecimal():
        entry["service_instance"] = int(match[8])
    if (hop := match[10] or match[11]) and not is_placeholder(hop):
        entry["next_hop"] = hop
    return entry


def _table(name: str, rows: list[str]) -> OverlayRoutes:
    table = OverlayRoutes(instances={})
    for index, row in enumerate(rows):
        if match := _COUNT.fullmatch(row):
            if match[2] != name:
                raise ValueError(f"Invalid overlay count: {row}")
            if index + 1 < len(rows):
                raise ValueError(
                    f"Unexpected row after overlay count: {rows[index + 1]}"
                )
            if match[1].isdecimal():
                table["unicast_routes_displayed"] = int(match[1])
        elif match := _route_row(row):
            vlans = table["instances"].setdefault(match[1], {})
            domains = vlans.setdefault(match[2], {})
            routes = domains.setdefault(match[3], {})
            add(routes, match[4], _route(match), row)
        else:
            raise ValueError(f"Invalid OTV route: {row}")
    if not table["instances"] and table.get("unicast_routes_displayed") != 0:
        raise ValueError(f"Missing route data for {name}")
    return table


@register(OS.CISCO_IOSXE, "show otv route")
class ShowOtvRouteParser(BaseParser[ShowOtvRouteResult, "ShowOtvRouteResultWithNulls"]):
    """Parse show otv route."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.ROUTING, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOtvRouteResult:
        """Read the CLI output."""
        result = ShowOtvRouteResult(overlays={})
        lines = []
        total = None
        for line in cli_lines(output):
            if total:
                raise ValueError(f"Unexpected row after total: {line}")
            if SEPARATOR_DASH_RE.fullmatch(line) or " ".join(line.split()) in {
                _CODES,
                _HEADER,
            }:
                continue
            if total := _TOTAL.fullmatch(line):
                if total[1].isdecimal():
                    result["total_unicast_routes_displayed"] = int(total[1])
            else:
                lines.append(line)
        for header, rows in blocks(lines, _TABLE):
            interface = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            add(result["overlays"], interface, _table(header[1], rows), header[0])
        if not result["overlays"]:
            raise ValueError("Missing OTV routing tables")
        return result
