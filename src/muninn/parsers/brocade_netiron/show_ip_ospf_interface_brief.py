"""Parse Brocade NetIron 'show ip ospf interface brief' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    cells,
    columns,
    heading,
    insert,
    lines,
    match,
    pair,
    port,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AreaId, InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_ip_ospf_interface_brief import (
        ShowIpOspfInterfaceBriefResultWithNulls,
    )


class OspfInterface(TypedDict):
    """Address, cost, state, and the two Nbrs (F/C) columns."""

    ip_address_mask: NotRequired[str]
    cost: NotRequired[int]
    state: NotRequired[str]
    neighbors_full: NotRequired[int]
    neighbors_count: NotRequired[int]


class ShowIpOspfInterfaceBriefResult(TypedDict):
    """OSPF interfaces by area and name."""

    total_interfaces: NotRequired[int]
    areas: dict[AreaId, dict[InterfaceName, OspfInterface]]


@register(OS.BROCADE_NETIRON, "show ip ospf interface brief")
class ShowIpOspfInterfaceBriefParser(
    BaseParser[
        ShowIpOspfInterfaceBriefResult, "ShowIpOspfInterfaceBriefResultWithNulls"
    ]
):
    """Parse 'show ip ospf interface brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfInterfaceBriefResult:
        """Parse the output of 'show ip ospf interface brief'."""
        rows = lines(output, cls.command)
        count = match(rf"Number of Interfaces is (\d+|{MISSING})", rows[0])
        result = ShowIpOspfInterfaceBriefResult(areas={})
        if populated(count[1]):
            result["total_interfaces"] = int(count[1])
        for row in heading(
            rows[1:], "Interface Area IP Addr/Mask Cost State Nbrs(F/C)"
        ):
            found = match(
                rf"([a-zA-Z]+\s*\d+(?:/\d+)?)\s+([\d.]+)\s+({IPV4_PREFIX}|{MISSING})"
                r"\s+(.+)",
                row,
            )
            name, area, address = found.groups()[:3]
            cost, state, counts = columns(row, found.start(4), (0, 6, 15))
            full, total = pair(counts, row)
            keys = ("cost", "state", "neighbors_full", "neighbors_count")
            entry = OspfInterface()
            if populated(address):
                entry["ip_address_mask"] = address
            cast(dict, entry).update(
                cells(
                    row,
                    keys,
                    (cost, state, full, total),
                    numbers=("cost", "neighbors_full", "neighbors_count"),
                )
            )
            insert(result["areas"].setdefault(area, {}), port(name), entry, row)
        return result
