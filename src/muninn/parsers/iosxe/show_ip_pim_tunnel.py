"""Parse IOS-XE IPv4 and IPv6 PIM register tunnels."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, unset
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_tunnel import (
        ShowIpPimTunnelResultWithNulls,
    )

RpAddress = Annotated[str, SchemaDoc("Rendezvous point address or embedded RP label.")]
TunnelType = Annotated[str, SchemaDoc("Tunnel type, such as PIM Encap or PIM Decap.")]
TunnelSourceOrInterface = Annotated[
    str, SchemaDoc("Source address, or the tunnel interface when the source is absent.")
]


class Tunnel(TypedDict):
    """Register tunnel distinguished by RP, direction, and source."""

    interface: str
    interface_marker: NotRequired[str]
    local_rp: NotRequired[bool]
    state: NotRequired[str]
    last_event: NotRequired[str]
    last_event_time: NotRequired[str]


class ShowIpPimTunnelResult(TypedDict):
    """PIM tunnels by rendezvous point, type, and source."""

    tunnels: dict[RpAddress, dict[TunnelType, dict[TunnelSourceOrInterface, Tunnel]]]


_TUNNEL = re.compile(
    rf"({INTERFACE_NAME})(\*?)\nType *: *(.+)\nRP *: *(.+?)(\*?)"
    r"(?:\nSource *: *(\S*))?(?:\nState *: *(.+))?"
    r"(?:\nLast event *: *(.+) \(([^)]+)\))?"
)


def _tunnel(block: str) -> tuple[str, str, str, Tunnel]:
    match = _TUNNEL.fullmatch(block)
    if not match:
        raise ValueError(f"Invalid PIM tunnel: {block}")
    name, marker, kind, rp, local, source, state, event, time = match.groups()
    tunnel = Tunnel(interface=canonical_interface_name(name, os=OS.CISCO_IOSXE))
    if marker:
        tunnel["interface_marker"] = marker
    if local:
        tunnel["local_rp"] = True
    if state and not unset(state):
        tunnel["state"] = state
    if event and not unset(event):
        tunnel["last_event"] = event
    if time and not unset(time):
        tunnel["last_event_time"] = time
    return (
        rp,
        kind,
        tunnel["interface"] if not source or unset(source) else source,
        tunnel,
    )


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 pim vrf (?P<vrf>{VRF_ARGUMENT}) tunnel",
    doc_template="show ipv6 pim vrf <vrf> tunnel",
)
@register(OS.CISCO_IOSXE, "show ip pim tunnel")
@register(OS.CISCO_IOSXE, "show ipv6 pim tunnel")
class ShowIpPimTunnelParser(
    BaseParser[ShowIpPimTunnelResult, "ShowIpPimTunnelResultWithNulls"]
):
    """Parse PIM register tunnels."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimTunnelResult:
        """Extract tunnel details including separate interface and RP markers."""
        tunnels: dict[str, dict[str, dict[str, Tunnel]]] = {}
        text = "\n".join(content_lines(output))
        for block in re.split(rf"\n(?={INTERFACE_NAME}\*?\n)", text):
            rp, kind, key, tunnel = _tunnel(block)
            sources = tunnels.setdefault(rp, {}).setdefault(kind, {})
            if key in sources:
                raise ValueError(f"Duplicate PIM tunnel: {block}")
            sources[key] = tunnel
        return {"tunnels": tunnels}
