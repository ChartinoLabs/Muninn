"""Parse NX-OS 'show interface <interface> counters' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._interface_counters import counter_rows
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_interface_counters import (
        ShowInterfaceCountersResultWithNulls,
    )


class DirectionCounters(TypedDict, total=False):
    """Traffic reported for one direction."""

    octets: int
    ucast_pkts: int
    mcast_pkts: int
    bcast_pkts: int
    pkts: int


class InterfaceCounters(TypedDict, total=False):
    """Traffic on a port or subinterface."""

    input: DirectionCounters
    output: DirectionCounters


class ShowInterfaceCountersResult(TypedDict):
    """Traffic counters by port."""

    interfaces: dict[InterfaceName, InterfaceCounters]


_HEADERS = {
    "InOctets InUcastPkts": ("in_octets", "in_ucast_pkts"),
    "InMcastPkts InBcastPkts": ("in_mcast_pkts", "in_bcast_pkts"),
    "OutOctets OutUcastPkts": ("out_octets", "out_ucast_pkts"),
    "OutMcastPkts OutBcastPkts": ("out_mcast_pkts", "out_bcast_pkts"),
    "InPkts OutPkts": ("in_pkts", "out_pkts"),
}


@register(
    OS.CISCO_NXOS,
    rf"show interface (?P<interface>(?!.*[|]){INTERFACE_ARGUMENT}) counters",
    doc_template="show interface <interface> counters",
)
class ShowInterfaceCountersParser(
    BaseParser[ShowInterfaceCountersResult, "ShowInterfaceCountersResultWithNulls"]
):
    """Parse 'show interface <interface> counters'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceCountersResult:
        """Read the CLI output."""
        interfaces: dict[str, InterfaceCounters] = {}
        for name, counters in counter_rows(output, _HEADERS):
            entry = interfaces.setdefault(name, {})
            for column, count in counters.items():
                direction, _, field = column.partition("_")
                if direction == "in":
                    values = entry.setdefault("input", {})
                else:
                    values = entry.setdefault("output", {})
                cast(dict[str, int], values)[field] = count
        return {"interfaces": interfaces}
