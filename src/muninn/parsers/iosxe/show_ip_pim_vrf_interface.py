"""Parse IOS-XE show ip pim vrf interface."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_vrf_interface import (
        ShowIpPimVrfInterfaceResultWithNulls,
    )


class PimInterface(TypedDict):
    """One multicast interface in the requested VRF."""

    address: str
    version: str
    mode: str
    neighbor_count: int
    query_interval: int
    dr_priority: int
    designated_router: str


class ShowIpPimVrfInterfaceResult(TypedDict):
    """Fields reported by show ip pim vrf interface."""

    interfaces: dict[InterfaceName, PimInterface]


@register(OS.CISCO_IOSXE, "show ip pim interface")
@register(OS.CISCO_IOSXE, r"show ip pim vrf (?P<vrf>\S+) interface")
class ShowIpPimVrfInterfaceParser(
    BaseParser[ShowIpPimVrfInterfaceResult, "ShowIpPimVrfInterfaceResultWithNulls"]
):
    """Parse show ip pim vrf interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfInterfaceResult:
        """Extract structured data from the CLI reply."""
        interfaces: dict[str, PimInterface] = {}
        for line in output.splitlines():
            match = re.fullmatch(
                r"\s*(\S+)\s+(\S+)\s+(v\d+)/(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+?)\s*",
                line,
            )
            if match:
                address, interface, version, mode, count, interval, priority, dr = (
                    match.groups()
                )
                interfaces[interface] = PimInterface(
                    address=address,
                    version=version,
                    mode=mode,
                    neighbor_count=int(count),
                    query_interval=int(interval),
                    dr_priority=int(priority),
                    designated_router=dr,
                )
        if not interfaces:
            msg = "No PIM interfaces found"
            raise ValueError(msg)
        return {"interfaces": interfaces}
