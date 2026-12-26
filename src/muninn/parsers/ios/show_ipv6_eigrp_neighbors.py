"""Read IOS IPv6 neighbors under their named EIGRP processes."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._eigrp import AsNumber, neighbor_lines, unwrap_neighbors
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_ipv6_eigrp_neighbors import (
        ShowIpv6EigrpNeighborsResultWithNulls,
    )


VirtualRouter = Annotated[str, SchemaDoc("EIGRP virtual router name.")]


class Neighbor(TypedDict):
    """Timing and queue statistics for one IPv6 neighbor."""

    handle: int
    hold_time_seconds: NotRequired[int]
    uptime: NotRequired[str]
    srtt_ms: NotRequired[int]
    rto: NotRequired[int]
    queue_count: NotRequired[int]
    sequence_number: NotRequired[int]


class NeighborTable(TypedDict):
    """Neighbors by interface and address."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, Neighbor]]


class VrfEntry(TypedDict):
    """Autonomous systems in one VRF."""

    autonomous_systems: dict[AsNumber, NeighborTable]


class Process(TypedDict):
    """Neighbor tables in one virtual router."""

    autonomous_systems: NotRequired[dict[AsNumber, NeighborTable]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]


class ShowIpv6EigrpNeighborsResult(TypedDict):
    """Named IPv6 EIGRP processes."""

    virtual_routers: dict[VirtualRouter, Process]


_ROW = re.compile(
    rf"(\d+)\s+([\da-fA-F:]+)\s+(\S+)\s+({NUMBER})\s+(\S+)\s+"
    rf"({NUMBER})\s+({NUMBER})\s+({NUMBER})(?:\s+({NUMBER}))?"
)


@register(OS.CISCO_IOS, "show ipv6 eigrp neighbors")
class ShowIpv6EigrpNeighborsParser(
    BaseParser[ShowIpv6EigrpNeighborsResult, "ShowIpv6EigrpNeighborsResultWithNulls"]
):
    """Keep identical link-local neighbors in distinct named processes separate."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.EIGRP, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6EigrpNeighborsResult:
        """Read neighbor handles and counters from wrapped IPv6 rows."""
        result: dict = {}
        found = False
        for table, line in neighbor_lines(unwrap_neighbors(output), result, named=True):
            if "neighbors" not in table or not (row := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid EIGRP neighbor: {line}")
            name = canonical_interface_name(row[3], os=OS.CISCO_IOS)
            entry = Neighbor(handle=int(row[1]))
            for key, value in zip(
                (
                    "hold_time_seconds",
                    "srtt_ms",
                    "rto",
                    "queue_count",
                    "sequence_number",
                ),
                (row[4], *row.groups()[5:]),
                strict=True,
            ):
                if value and not is_placeholder(value):
                    entry[key] = int(value)
            if not is_placeholder(row[5]):
                entry["uptime"] = row[5]
            add(table["neighbors"].setdefault(name, {}), row[2], entry, line)
            found = True
        if not found or result.keys() != {"virtual_routers"}:
            raise ValueError("Missing named EIGRP neighbor table")
        return cast(ShowIpv6EigrpNeighborsResult, result)
