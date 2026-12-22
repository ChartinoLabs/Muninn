"""Parse IOS-XR 'show l2route evpn mac all'."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_evpn_ethernet_segment import is_address

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2route_evpn_mac_all import (
        ShowL2routeEvpnMacAllResultWithNulls,
    )

Producer = Annotated[str, SchemaDoc("Route producer, such as `LOCAL` or `L2VPN`.")]
TopologyId = Annotated[str, SchemaDoc("Layer 2 topology ID.")]
MacAddress = Annotated[str, SchemaDoc("MAC address as printed.")]

# A binding can have several producers, each advertising several next hops.
Producers = dict[Producer, list[str]]
Routes = dict[TopologyId, dict[MacAddress, Producers]]


def route_lines(output: str) -> Iterator[tuple[list[str], list[str]]]:
    """Group wrapped next hops with their route before indexing the binding."""
    fields: list[str] = []
    hops: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if re.match(r"^\d+\s", line):
            if fields:
                yield fields, hops
            *fields, hop = line.split()
            if len(fields) < 3 or not MAC_ADDRESS_RE.fullmatch(fields[1]):
                raise ValueError(line)
            hops = [hop]
        elif (
            is_address(line)
            or re.fullmatch(r"[\da-fA-F:.]+/[^\s/]+/\S+", line)
            or (raw[:1].isspace() and INTERFACE_NAME_RE.fullmatch(line))
        ):
            if not fields:
                raise ValueError(f"Orphan next hop: {line}")
            hops.append(line)
    if fields:
        yield fields, hops


def add_route(routes: Producers, producer: str, hops: list[str]) -> None:
    """Combine separate paths for the same producer."""
    if producer.lower() in {"n/a", "-", "none"}:
        raise ValueError("Missing route producer")
    current = routes.setdefault(producer, [])
    for hop in hops:
        if hop.lower() in {"n/a", "-", "none"}:
            continue
        if INTERFACE_NAME_RE.fullmatch(hop):
            hop = canonical_interface_name(hop, os=OS.CISCO_IOSXR)
        if hop in current:
            raise ValueError(f"Repeated next hop: {hop}")
        current.append(hop)


@register(OS.CISCO_IOSXR, "show l2route evpn mac all")
class ShowL2routeEvpnMacAllParser(
    BaseParser[Routes, "ShowL2routeEvpnMacAllResultWithNulls"]
):
    """Parse l2route evpn mac all output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Routes:
        """Extract l2route evpn mac all data."""
        rows: Routes = {}
        for fields, hops in route_lines(output):
            topology, mac, producer = fields
            routes = rows.setdefault(topology, {}).setdefault(mac, {})
            add_route(routes, producer, hops)
        if not rows and "Topo ID" not in output:
            raise ValueError("Missing route table")
        return rows
