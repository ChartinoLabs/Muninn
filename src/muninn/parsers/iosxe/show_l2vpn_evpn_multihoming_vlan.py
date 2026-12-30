"""Parse IOS-XE 'show l2vpn evpn multihoming vlan' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Esi, interface, present
from muninn.parsers.iosxe._l2route import table
from muninn.parsers.iosxe._mpls import PLACEHOLDER
from muninn.parsers.iosxe.show_l2vpn_evpn_ethernet_segment import ESI
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_multihoming_vlan import (
        ShowL2vpnEvpnMultihomingVlanResultWithNulls,
    )


class ShowL2vpnEvpnMultihomingVlanResult(TypedDict):
    """Switchports by VLAN and Ethernet segment."""

    vlans: dict[VlanId, dict[Esi, list[str]]]


@register(OS.CISCO_IOSXE, "show l2vpn evpn multihoming vlan")
class ShowL2vpnEvpnMultihomingVlanParser(
    BaseParser[
        ShowL2vpnEvpnMultihomingVlanResult,
        "ShowL2vpnEvpnMultihomingVlanResultWithNulls",
    ]
):
    """Parse multihoming switchports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnMultihomingVlanResult:
        """Read multihoming switchports."""
        result = ShowL2vpnEvpnMultihomingVlanResult(vlans={})
        for row, _ in table(output, "VLAN ESI Switchport", cls.command):
            match = re.fullmatch(
                rf"(\d+)\s+({ESI})(?:\s+({INTERFACE_NAME}|{PLACEHOLDER}))?", row.strip()
            )
            if not match:
                raise ValueError(f"Invalid multihoming VLAN: {row}")
            ports = result["vlans"].setdefault(match[1], {}).setdefault(match[2], [])
            if not match[3] or not present(match[3]):
                continue
            name = interface(match[3])
            if name in ports:
                raise ValueError(f"Duplicate switchport: {row}")
            ports.append(name)
        return result
