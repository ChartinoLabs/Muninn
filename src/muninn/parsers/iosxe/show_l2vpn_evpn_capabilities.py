"""Parse IOS-XE 'show l2vpn evpn capabilities' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, lines, present
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_capabilities import (
        ShowL2vpnEvpnCapabilitiesResultWithNulls,
    )

Capability = Annotated[str, SchemaDoc("EVPN platform capability as printed.")]


class ShowL2vpnEvpnCapabilitiesResult(TypedDict):
    """Support status by platform capability."""

    capabilities: dict[Capability, str]


@register(OS.CISCO_IOSXE, "show l2vpn evpn capabilities")
class ShowL2vpnEvpnCapabilitiesParser(
    BaseParser[
        ShowL2vpnEvpnCapabilitiesResult, "ShowL2vpnEvpnCapabilitiesResultWithNulls"
    ]
):
    """Parse the platform capability list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnCapabilitiesResult:
        """Preserve feature names and support states."""
        rows = lines(output)
        if next(rows, None) != "EVPN Platform Capabilities":
            raise ValueError("Missing EVPN platform capabilities header")
        capabilities: dict[str, str] = {}
        for line in rows:
            name, sep, state = line.partition(":")
            if not sep or not name.strip() or not state.strip():
                raise ValueError(f"Invalid EVPN capability: {line}")
            if present(state.strip()):
                add(capabilities, name.strip(), state.strip(), line)
        if not capabilities:
            raise ValueError("No EVPN capabilities")
        return {"capabilities": capabilities}
