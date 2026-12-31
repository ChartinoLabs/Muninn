"""Parse Brocade NetIron 'show ip ospf neighbor' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    cells,
    columns,
    insert,
    lines,
    match,
    port,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborRouterId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_ip_ospf_neighbor import (
        ShowIpOspfNeighborResultWithNulls,
    )


class Neighbor(TypedDict):
    """Local address and neighbor details on a port."""

    address: NotRequired[str]
    priority: NotRequired[int]
    state: NotRequired[str]
    neighbor_address: NotRequired[str]
    state_changes: NotRequired[int]
    options: NotRequired[int]
    retransmitted_lsas: NotRequired[int]


class ShowIpOspfNeighborResult(TypedDict):
    """Neighbor totals and adjacencies by local port and router ID."""

    total_neighbors: NotRequired[int]
    full_neighbors: NotRequired[int]
    neighbors: dict[LocalInterface, dict[NeighborRouterId, Neighbor]]


@register(OS.BROCADE_NETIRON, "show ip ospf neighbor")
class ShowIpOspfNeighborParser(
    BaseParser[ShowIpOspfNeighborResult, "ShowIpOspfNeighborResultWithNulls"]
):
    """Parse 'show ip ospf neighbor'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfNeighborResult:
        """Parse the output of 'show ip ospf neighbor'."""
        rows = lines(output, cls.command)
        result = ShowIpOspfNeighborResult(neighbors={})
        if count := re.fullmatch(
            rf"Number of Neighbors is (\d+|{MISSING}), in FULL state (\d+|{MISSING})",
            rows[0],
        ):
            totals = ("total_neighbors", "full_neighbors")
            cast(dict, result).update(
                cells(rows[0], totals, count.groups(), numbers=totals)
            )
            rows.pop(0)
        match(
            r"Port\s+Address\s+Pri\s+State\s+Neigh Address\s+"
            r"Neigh ID\s+Ev\s+Opt?\s+Cnt",
            rows[0] if rows else "",
        )
        if len(rows) < 2:
            raise ValueError("Missing neighbor rows")
        for row in rows[1:]:
            found = match(
                rf"(\d+/\d+|[A-Za-z]+\d+)\s+({IPV4_ADDRESS}|{MISSING})\s+(\S+)\s+(\S+)"
                rf"\s+({IPV4_ADDRESS}|{MISSING})\s+({IPV4_ADDRESS})\s+.+",
                row,
            )
            local, address, priority, state, remote, rid = found.groups()
            events, options, retransmitted = columns(row, found.end(6), (2, 5, 9))
            entry = Neighbor()
            keys = (
                "address",
                "neighbor_address",
                "priority",
                "state",
                "state_changes",
                "options",
                "retransmitted_lsas",
            )
            cast(dict, entry).update(
                cells(
                    row,
                    keys,
                    (address, remote, priority, state, events, options, retransmitted),
                    numbers=(
                        "priority",
                        "state_changes",
                        "options",
                        "retransmitted_lsas",
                    ),
                )
            )
            insert(result["neighbors"].setdefault(port(local), {}), rid, entry, row)
        return result
