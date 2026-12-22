"""Parse IOS-XR show mpls ldp graceful-restart."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._mpls import IP_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_graceful_restart import RestartWithNulls


class Neighbor(TypedDict):
    """Graceful restart peer."""

    up: str
    connect_count: int
    liveness_timer: NotRequired[str]
    recovery_timer: NotRequired[str]


class Restart(TypedDict):
    """Timers and neighbor inventory."""

    forwarding_state_hold_timer: NotRequired[str]
    neighbor_count: NotRequired[int]
    neighbors: NotRequired[dict[NeighborAddress, Neighbor]]


def _neighbor(result: Restart, line: str) -> None:
    address, up, count, timers = line.split(maxsplit=3)
    live, recovery = (
        re.split(r"\s{2,}", timers) if len(timers.split()) > 2 else timers.split()
    )
    if not re.fullmatch(IP_ADDRESS, address):
        raise ValueError("Invalid GR neighbor")
    entry = Neighbor(up=up, connect_count=int(count))
    if live.lower() not in {"-", "n/a", "none"}:
        entry["liveness_timer"] = live
    if recovery.lower() not in {"-", "n/a", "none"}:
        entry["recovery_timer"] = recovery
    neighbors = result.setdefault("neighbors", {})
    if address in neighbors:
        raise ValueError("Duplicate GR neighbor")
    neighbors[address] = entry


@register(OS.CISCO_IOSXR, "show mpls ldp graceful-restart")
class ShowMplsLdpGracefulRestartParser(BaseParser[Restart, "RestartWithNulls"]):
    """Parse mpls ldp graceful-restart output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Restart:
        """Return structured mpls ldp graceful-restart data."""
        result = Restart()
        for raw in output.splitlines():
            line = raw.strip()
            if m := re.fullmatch(r"Forwarding State Hold timer\s*:\s*(.+)", line):
                result["forwarding_state_hold_timer"] = m[1]
            elif m := re.fullmatch(r"GR Neighbors\s*:\s*(\d+)", line):
                result["neighbor_count"] = int(m[1])
            elif line.startswith("Neighbor ID"):
                result.setdefault("neighbors", {})
            elif re.match(rf"{IP_ADDRESS}(?=\s|$)", line):
                _neighbor(result, line)
        if result.get("neighbor_count") == 0:
            result.setdefault("neighbors", {})
        if not result:
            raise ValueError("No graceful restart data")
        return result
