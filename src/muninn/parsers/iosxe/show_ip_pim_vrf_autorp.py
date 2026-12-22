"""Parse IOS-XE show ip pim vrf autorp."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_vrf_autorp import (
        ShowIpPimVrfAutorpResultWithNulls,
    )


class ShowIpPimVrfAutorpResult(TypedDict):
    """Fields reported by show ip pim vrf autorp."""

    enabled: bool
    discovery_mtu: int
    joined_interfaces: NotRequired[list[str]]
    sparse_mode: NotRequired[bool]
    announce_sent: NotRequired[int]
    announce_received: NotRequired[int]
    discovery_sent: NotRequired[int]
    discovery_received: NotRequired[int]


@register(OS.CISCO_IOSXE, r"show ip pim vrf (?P<vrf>\S+) autorp")
class ShowIpPimVrfAutorpParser(
    BaseParser[ShowIpPimVrfAutorpResult, "ShowIpPimVrfAutorpResultWithNulls"]
):
    """Parse show ip pim vrf autorp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfAutorpResult:
        """Extract structured data from the CLI reply."""
        state = re.search(r"AutoRP is (enabled|disabled)", output)
        mtu = re.search(r"RP Discovery packet MTU is (\d+)", output)
        if not state or not mtu:
            msg = "Missing AutoRP status or MTU"
            raise ValueError(msg)
        result = ShowIpPimVrfAutorpResult(
            enabled=state[1] == "enabled",
            discovery_mtu=int(mtu[1]),
        )
        joined = re.findall(r"224\.0\.1\.40 is joined on (\S+)\.", output)
        if joined:
            result["joined_interfaces"] = joined
        sparse = re.search(
            r"groups over sparse mode interface is (enabled|disabled)", output
        )
        if sparse:
            result["sparse_mode"] = sparse[1] == "enabled"
        stats = re.search(
            r"RP Announce: (\d+)/(\d+), RP Discovery: (\d+)/(\d+)", output
        )
        if stats:
            (
                result["announce_sent"],
                result["announce_received"],
                result["discovery_sent"],
                result["discovery_received"],
            ) = map(int, stats.groups())
        return result
