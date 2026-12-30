"""Parse IOS-XE show mpls traffic-eng autoroute."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import (
    IGP_AREA,
    NUMBER,
    PLACEHOLDER,
    IgpProtocol,
    MplsLines,
    has_value,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_traffic_eng_autoroute import (
        ShowMplsTrafficEngAutorouteResultWithNulls,
    )


DestinationAddress = Annotated[
    str, SchemaDoc("Autoroute destination address or IS-IS system ID.")
]
Process = Annotated[
    str, SchemaDoc("IGP process, or `null` when an IS-IS destination prints none.")
]


class Tunnel(TypedDict):
    """Load balancing and announcement settings for one tunnel."""

    load_balancing_metric: NotRequired[int]
    next_hop: NotRequired[str]
    flags: NotRequired[str]


class Destination(TypedDict):
    """Tunnel count and routes to a destination in one IGP area."""

    tunnel_count: int
    tunnels: dict[InterfaceName, Tunnel]


class ShowMplsTrafficEngAutorouteResult(TypedDict):
    """Autorouting status and any advertised destinations."""

    autorouting: str
    reason: NotRequired[str]
    destinations: NotRequired[
        dict[
            DestinationAddress,
            dict[IgpProtocol, dict[Process, dict[AreaId, Destination]]],
        ]
    ]


_DESTINATION = rf"destination ({IPV4_ADDRESS}), area {IGP_AREA}, has (\d+) tunnels"
_ISIS_DESTINATION = (
    r"destination ([\da-fA-F]{4}(?:\.[\da-fA-F]{4}){2}\.[\da-fA-F]{2}), "
    r"area (isis)\s+(level-\d), has (\d+) tunnels"
)
_TUNNEL = (
    rf"({INTERFACE_NAME})\s*\(load balancing metric {NUMBER}, "
    rf"nexthop ({IPV4_ADDRESS}|{PLACEHOLDER})\)"
)


def _tunnels(lines: MplsLines) -> dict[InterfaceName, Tunnel]:
    tunnels: dict[InterfaceName, Tunnel] = {}
    while row := lines.accept(_TUNNEL):
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        if name in tunnels:
            raise ValueError(f"Duplicate autoroute tunnel: {row[0]}")
        entry = Tunnel()
        if row[2]:
            entry["load_balancing_metric"] = int(row[2])
        if has_value(row[3]):
            entry["next_hop"] = row[3]
        if (flags := lines.accept(r"\(flags: (.+)\)")) and has_value(flags[1]):
            entry["flags"] = flags[1]
        tunnels[name] = entry
    return tunnels


@register(OS.CISCO_IOSXE, "show mpls traffic-eng autoroute")
class ShowMplsTrafficEngAutorouteParser(
    BaseParser[
        ShowMplsTrafficEngAutorouteResult, "ShowMplsTrafficEngAutorouteResultWithNulls"
    ]
):
    """Parse MPLS TE autorouting status and tunnel metrics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngAutorouteResult:
        """Read MPLS TE autorouting status and tunnel metrics."""
        lines = MplsLines(output)
        status = lines.take(r"MPLS TE autorouting ([^:]+)(?:: (.+))?")
        result = ShowMplsTrafficEngAutorouteResult(autorouting=status[1])
        if status[2]:
            result["reason"] = status[2]
        while lines.line:
            if row := lines.accept(_ISIS_DESTINATION):
                address, protocol, area, count = row.groups()
                process = "null"
            else:
                row = lines.take(_DESTINATION)
                address, protocol, process, area, count = row.groups()
            protocols = result.setdefault("destinations", {}).setdefault(address, {})
            areas = protocols.setdefault(protocol, {}).setdefault(process, {})
            if area in areas:
                raise ValueError(f"Duplicate autoroute destination: {row[0]}")
            areas[area] = Destination(tunnel_count=int(count), tunnels=_tunnels(lines))
        return result
