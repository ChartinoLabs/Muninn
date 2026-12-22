"""Parse IOS-XE show ip pim vrf tunnel."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_vrf_tunnel import (
        ShowIpPimVrfTunnelResultWithNulls,
    )

RpAddress = Annotated[str, SchemaDoc("Rendezvous point's IP address.")]
TunnelType = Annotated[
    str, SchemaDoc("Tunnel type, such as `PIM Encap` or `PIM Decap`.")
]
TunnelSource = Annotated[
    str, SchemaDoc("Tunnel source address or `-` when no source is shown.")
]


class Tunnel(TypedDict):
    """Register tunnel distinguished by RP, direction and source."""

    local_rp: bool
    state: str


class ShowIpPimVrfTunnelResult(TypedDict):
    """Fields reported by show ip pim vrf tunnel."""

    tunnels: dict[RpAddress, dict[TunnelType, dict[TunnelSource, Tunnel]]]


@register(OS.CISCO_IOSXE, r"show ip pim vrf (?P<vrf>\S+) tunnel")
class ShowIpPimVrfTunnelParser(
    BaseParser[ShowIpPimVrfTunnelResult, "ShowIpPimVrfTunnelResultWithNulls"]
):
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
