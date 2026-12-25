"""Parse IOS-XE show mpls l2transport summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._l2vpn import insert, interface
from ._mpls import NUMBER, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_l2transport_summary import (
        ShowMplsL2transportSummaryResultWithNulls,
    )


VcState = Annotated[str, SchemaDoc("Reported VC state, including unknown.")]


class Destination(TypedDict):
    """VC counts for one destination address."""

    total_vcs: NotRequired[int]
    states: NotRequired[dict[VcState, int]]
    active_vcs: NotRequired[dict[InterfaceName, int]]


class ShowMplsL2transportSummaryResult(TypedDict):
    """L2 transport counts by destination."""

    destinations: dict[NeighborAddress, Destination]


_DESTINATION = rf"Destination address: ({IPV4_ADDRESS}), total number of vc: {NUMBER}"
_ACTIVE = rf"{NUMBER} active vc on MPLS interface ({INTERFACE_NAME})"


def _counts(line: str) -> dict[str, int]:
    states: dict[str, int] = {}
    for item in line.split(","):
        match = re.fullmatch(rf"{NUMBER}\s+(\S.*)", item.strip())
        if not match:
            raise ValueError(f"Invalid VC counts: {line}")
        if match[1]:
            insert(states, match[2], int(match[1]), line)
    return states


@register(OS.CISCO_IOSXE, "show mpls l2transport summary")
class ShowMplsL2transportSummaryParser(
    BaseParser[
        ShowMplsL2transportSummaryResult, "ShowMplsL2transportSummaryResultWithNulls"
    ]
):
    """Parse show mpls l2transport summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowMplsL2transportSummaryResult:
        """Read show mpls l2transport summary output."""
        lines = MplsLines(output)
        destinations: dict[str, Destination] = {}
        while lines.line:
            row = lines.take(_DESTINATION)
            entry = Destination()
            if (
                lines.line
                and not re.fullmatch(_ACTIVE, lines.line)
                and not re.fullmatch(_DESTINATION, lines.line)
            ):
                entry["states"] = _counts(lines.take(r".+")[0])
            if row[2]:
                entry["total_vcs"] = int(row[2])
            while active := lines.accept(_ACTIVE):
                if active[1]:
                    insert(
                        entry.setdefault("active_vcs", {}),
                        interface(active[2]),
                        int(active[1]),
                        active[0],
                    )
            insert(destinations, row[1], entry, row[0])
        if not destinations:
            raise ValueError("No L2 transport destinations")
        return ShowMplsL2transportSummaryResult(destinations=destinations)
