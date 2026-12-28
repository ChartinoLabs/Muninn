"""Parse IOS-XE show ip pim vrf neighbor."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_vrf_neighbor import (
        ShowIpPimVrfNeighborResultWithNulls,
    )


class PimNeighbor(TypedDict):
    """PIM peer on a specific interface."""

    uptime: str
    expires: str
    version: str
    dr_priority: str
    capabilities: list[str]


class ShowIpPimVrfNeighborResult(TypedDict):
    """Fields reported by show ip pim vrf neighbor."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, PimNeighbor]]


@register(OS.CISCO_IOSXE, "show ip pim neighbor")
@register(OS.CISCO_IOSXE, r"show ip pim vrf (?P<vrf>\S+) neighbor")
class ShowIpPimVrfNeighborParser(
    BaseParser[ShowIpPimVrfNeighborResult, "ShowIpPimVrfNeighborResultWithNulls"]
):
    """Parse show ip pim vrf neighbor."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfNeighborResult:
        """Extract structured data from the CLI reply."""
        neighbors: dict[str, dict[str, PimNeighbor]] = {}
        for line in output.splitlines():
            match = re.fullmatch(
                r"\s*([\d.]+)\s+(\S+)\s+(\S+)/(\S+)\s+(v\d+)\s+(\S+)\s*/\s*(.*)", line
            )
            if match:
                address, interface, uptime, expires, version, priority, flags = (
                    match.groups()
                )
                neighbors.setdefault(interface, {})[address] = PimNeighbor(
                    uptime=uptime,
                    expires=expires,
                    version=version,
                    dr_priority=priority,
                    capabilities=[flag for flag in flags.split() if flag != "DR"],
                )
        if not neighbors:
            msg = "No PIM neighbors found"
            raise ValueError(msg)
        return {"neighbors": neighbors}
