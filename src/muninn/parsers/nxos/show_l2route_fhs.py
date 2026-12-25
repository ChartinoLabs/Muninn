"""Parse 'show l2route fhs all' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import insert, reported, table_rows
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
    from muninn.nulls.nxos.show_l2route_fhs import ShowL2routeFhsResultWithNulls


class FhsRoute(Route):
    """Additional columns for a single first-hop security route."""

    next_hop_flags: NotRequired[str]


class ShowL2routeFhsResult(TypedDict):
    """Routes by topology, MAC address, host address, and next hop."""

    topologies: dict[
        Topology, dict[MacAddress, dict[HostAddress, dict[NextHop, FhsRoute]]]
    ]


_ROW = re.compile(
    MAC
    + r"(?P<host>\S+)\s+"
    + COLUMNS
    + r"(?P<hop>\S+)(?:\s+\(Flags: (?P<hop_flags>.+)\))?"
)
_HEADER = "Topo ID Mac Address Host IP Prod Flags Seq No Next-Hops"


@register(
    OS.CISCO_NXOS,
    r"show l2route fhs topology (?P<vlan>\d+)",
    doc_template="show l2route fhs topology <vlan>",
)
@register(OS.CISCO_NXOS, "show l2route fhs all")
class ShowL2routeFhsParser(
    BaseParser[ShowL2routeFhsResult, "ShowL2routeFhsResultWithNulls"]
):
    """Parse 'show l2route fhs all' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2routeFhsResult:
        """Index routes without merging different next hops."""
        result = ShowL2routeFhsResult(topologies={})
        for line in table_rows(
            output, _HEADER, ("Prod", "Flags", "Seq No", "Next-Hops")
        ):
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid L2 route: {line}")
            entry = FhsRoute()
            route_fields(row, entry)
            if row["hop_flags"] and reported(row["hop_flags"]):
                entry["next_hop_flags"] = row["hop_flags"]
            macs = result["topologies"].setdefault(row[1], {})
            hops = macs.setdefault(row[2], {}).setdefault(row["host"], {})
            insert(hops, next_hop(row["hop"]), entry, row[0])
        if not result["topologies"]:
            raise ValueError("No L2 routes")
        return result
