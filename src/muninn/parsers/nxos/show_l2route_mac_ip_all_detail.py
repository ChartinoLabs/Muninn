"""Parse 'show l2route mac-ip all detail' on NX-OS."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import Field, insert, read_fields, table_rows
from ._l2route import (
    COLUMNS,
    MAC,
    HostAddress,
    MacAddress,
    NextHop,
    Route,
    Topology,
    next_hop,
    route_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_l2route_mac_ip_all_detail import (
        ShowL2routeMacIpAllDetailResultWithNulls,
    )


class MacIpRoute(Route):
    """Additional columns for a single MAC-IP route."""

    sent_to: NotRequired[str]
    soo: NotRequired[str]
    l3_info: NotRequired[str]


class ShowL2routeMacIpAllDetailResult(TypedDict):
    """Routes by topology, MAC address, host address, and next hop."""

    topologies: dict[
        Topology, dict[MacAddress, dict[HostAddress, dict[NextHop, MacIpRoute]]]
    ]


_ROW = re.compile(MAC + COLUMNS + r"(?P<host>\S+)\s+(?P<hop>\S+)")
_HEADER = "Topology Mac Address Prod Flags Seq No Host IP Next-Hops"

_DETAILS: dict[str, Field] = {
    "Sent To": ("sent_to", str),
    "SOO": ("soo", str),
    "L3-Info": ("l3_info", str),
}


def _routes(output: str) -> Iterator[tuple[re.Match[str], list[str]]]:
    row = None
    details: list[str] = []
    for line in table_rows(output, _HEADER, ("Prod", "Flags", "Seq No", "Host IP")):
        if match := _ROW.fullmatch(line):
            if row:
                yield row, details
            row, details = match, []
        elif row:
            details.append(line)
        else:
            raise ValueError(f"Invalid MAC-IP row: {line}")
    if row:
        yield row, details


@register(OS.CISCO_NXOS, "show l2route mac-ip all detail")
class ShowL2routeMacIpAllDetailParser(
    BaseParser[
        ShowL2routeMacIpAllDetailResult, "ShowL2routeMacIpAllDetailResultWithNulls"
    ]
):
    """Parse 'show l2route mac-ip all detail' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeMacIpAllDetailResult:
        """Index routes without merging different next hops."""
        result = ShowL2routeMacIpAllDetailResult(topologies={})
        for row, details in _routes(output):
            entry = cast(MacIpRoute, read_fields(details, _DETAILS))
            route_fields(row, entry)

            macs = result["topologies"].setdefault(row[1], {})
            hops = macs.setdefault(row[2], {}).setdefault(row["host"], {})
            insert(hops, next_hop(row["hop"]), entry, row[0])
        if not result["topologies"]:
            raise ValueError("No L2 routes")
        return result
