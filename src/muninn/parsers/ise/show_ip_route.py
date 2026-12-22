"""Parse the ISE destination, gateway and interface table."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_ip_route import ShowIpRouteResultWithNulls

Destination = Annotated[
    str, SchemaDoc("Destination IPv4 address, prefix or `default`.")
]


class Route(TypedDict):
    """Gateway addresses for each egress interface."""

    interfaces: dict[InterfaceName, list[str]]


class ShowIpRouteResult(TypedDict):
    """Routes keyed by destination, including the default route."""

    routes: dict[Destination, Route]


@register(OS.CISCO_ISE, "show ip route")
class ShowIpRouteParser(BaseParser[ShowIpRouteResult, "ShowIpRouteResultWithNulls"]):
    """Read all paths and collapse repeated identical rows."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteResult:
        """Keep native ISE interface names such as eth0 and podman1."""
        routes: dict[str, Route] = {}
        for line in output.splitlines():
            if not line.strip(" -\t") or line.split() == [
                "Destination",
                "Gateway",
                "Iface",
            ]:
                continue
            row = re.fullmatch(
                r"\s*(default|[\d.]+(?:/\d+)?)\s+([\d.]+)\s+(\S+)\s*", line
            )
            if not row:
                raise ValueError(f"Invalid ISE route: {line}")
            destination, gateway, interface = row.groups()
            route = routes.setdefault(destination, Route(interfaces={}))
            gateways = route["interfaces"].setdefault(interface, [])
            if gateway not in gateways:
                gateways.append(gateway)
        if not routes:
            raise ValueError("No ISE routes")
        return ShowIpRouteResult(routes=routes)
