"""Parse 'show l2route evpn mac all' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import insert, reported, table_rows
from ._l2route import (
    COLUMNS,
    MAC,
    MacAddress,
    NextHop,
    Route,
    Topology,
    next_hop,
    route_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_l2route_evpn_mac import (
        ShowL2routeEvpnMacResultWithNulls,
    )


class MacRoute(Route):
    """Additional columns for a single EVPN MAC route."""

    label: NotRequired[int]


class ShowL2routeEvpnMacResult(TypedDict):
    """Routes by topology, MAC address, and next hop."""

    topologies: dict[Topology, dict[MacAddress, dict[NextHop, MacRoute]]]


_ROW = re.compile(MAC + COLUMNS + r"(?P<hop>\S+)(?:\s+\(Label: (?P<label>[^)]+)\))?")
_HEADER = "Topology Mac Address Prod Flags Seq No Next-Hops"


@register(
    OS.CISCO_NXOS,
    rf"show l2route evpn mac evi (?P<evi>\d+) mac (?P<mac>{MAC_ADDRESS})",
    doc_template="show l2route evpn mac evi <evi> mac <mac>",
)
@register(OS.CISCO_NXOS, "show l2route evpn mac all")
class ShowL2routeEvpnMacParser(
    BaseParser[ShowL2routeEvpnMacResult, "ShowL2routeEvpnMacResultWithNulls"]
):
    """Parse 'show l2route evpn mac all' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnMacResult:
        """Index routes without merging different next hops."""
        result = ShowL2routeEvpnMacResult(topologies={})
        for line in table_rows(
            output, _HEADER, ("Prod", "Flags", "Seq No", "Next-Hops")
        ):
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid L2 route: {line}")
            entry = MacRoute()
            route_fields(row, entry)
            if row["label"] and reported(row["label"]):
                if not row["label"].isdecimal():
                    raise ValueError(f"Invalid label: {line}")
                entry["label"] = int(row["label"])
            macs = result["topologies"].setdefault(row[1], {})
            hops = macs.setdefault(row[2], {})
            insert(hops, next_hop(row["hop"]), entry, row[0])
        if not result["topologies"]:
            raise ValueError("No L2 routes")
        return result
