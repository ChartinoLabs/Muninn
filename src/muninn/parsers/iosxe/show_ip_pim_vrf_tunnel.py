"""Parse IOS-XE show ip pim vrf tunnel."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class Tunnel(TypedDict):
    """Register tunnel distinguished by RP, direction and source."""

    local_rp: bool
    state: str


class ShowIpPimVrfTunnelResult(TypedDict):
    """Fields reported by show ip pim vrf tunnel."""

    tunnels: dict[str, dict[str, dict[str, Tunnel]]]


@register(OS.CISCO_IOSXE, r"show ip pim vrf (?P<vrf>\S+) tunnel")
class ShowIpPimVrfTunnelParser(BaseParser[ShowIpPimVrfTunnelResult]):
    """Parse show ip pim vrf tunnel."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfTunnelResult:
        """Extract structured data from the CLI reply."""
        tunnels: dict[str, dict[str, dict[str, Tunnel]]] = {}
        for match in re.finditer(
            r"Type\s*:\s*(.+?)\s+RP\s*:\s*([\d.]+)(\*?)\s+Source\s*:\s*(\S+)\s+State\s*:\s*(\S+)",
            output,
        ):
            kind, rp, local, source, state = match.groups()
            tunnels.setdefault(rp, {}).setdefault(kind, {})[source] = Tunnel(
                local_rp=bool(local), state=state
            )
        if not tunnels:
            msg = "No PIM tunnels found"
            raise ValueError(msg)
        return {"tunnels": tunnels}
