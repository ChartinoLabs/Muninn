"""Parse Huawei VRP 'display ipv6 neighbors' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    insert,
    lines,
    paired_fields,
    port_name,
    totals,
)
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_ipv6_neighbors import (
        DisplayIpv6NeighborsResultWithNulls,
    )


class Neighbor(TypedDict, total=False):
    """Link, age and security attributes on one interface."""

    link_layer: str
    state: str
    age: int | str
    vlan: int
    cevlan: int
    is_router: bool
    secure_flag: str
    nickname: str


Neighbors = dict[NeighborAddress, dict[LocalInterface, Neighbor]]


class DisplayIpv6NeighborsResult(TypedDict, total=False):
    """Neighbors by address and link, scoped by VPN when printed."""

    neighbors: Neighbors
    vpn_instances: dict[VrfName, Neighbors]
    total: int
    dynamic: int
    static: int


_LABELS = {
    "Link-layer": "link_layer",
    "State": "state",
    "Interface": "interface",
    "Age": "age",
    "VLAN": "vlan",
    "CEVLAN": "cevlan",
    "VPN name": "vpn",
    "Is Router": "is_router",
    "Secure FLAG": "secure_flag",
    "Nickname": "nickname",
}


def _neighbor(
    result: DisplayIpv6NeighborsResult, address: str, rows: list[str]
) -> None:
    values = paired_fields(rows, _LABELS, numbers=("vlan", "cevlan"))
    if "interface" not in values:
        raise ValueError(f"Missing neighbor interface: {address} {rows}")
    port = port_name(str(values.pop("interface")), str(rows))
    if "is_router" in values:
        flag = values["is_router"]
        if flag not in ("TRUE", "FALSE"):
            raise ValueError(f"Invalid Is Router: {flag}")
        values["is_router"] = flag == "TRUE"
    if "age" in values and str(values["age"]).isdecimal():
        values["age"] = int(values["age"])
    if "vpn" in values:
        vpn = str(values.pop("vpn"))
        neighbors = result.setdefault("vpn_instances", {}).setdefault(vpn, {})
    else:
        neighbors = result.setdefault("neighbors", {})
    insert(
        neighbors.setdefault(address, {}),
        port,
        cast(Neighbor, values),
        f"{address} {port}",
    )


@register(OS.HUAWEI_VRP, "display ipv6 neighbors")
class DisplayIpv6NeighborsParser(
    BaseParser[DisplayIpv6NeighborsResult, "DisplayIpv6NeighborsResultWithNulls"]
):
    """Parse 'display ipv6 neighbors'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> DisplayIpv6NeighborsResult:
        """Parse the output of 'display ipv6 neighbors'."""
        rows = lines(output)
        result = cast(
            DisplayIpv6NeighborsResult,
            totals(rows.pop(), ("Total", "Dynamic", "Static")),
        )
        for header, data in blocks(rows, re.compile(r"IPv6 Address\s*:\s*(\S+)")):
            _neighbor(result, header[1], data)
        if not rows and result.get("total") == 0:
            result["neighbors"] = {}
        return result
