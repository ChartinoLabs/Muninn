"""Parse IOS-XE all-active MH and ESI-MLAG EVPN VLAN summaries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, present
from muninn.parsers.iosxe._l2route import table
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._mpls import NUMBER
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_all_active_mh_vlan_brief import (
        ShowL2vpnEvpnAllActiveMhVlanBriefResultWithNulls,
    )


class Vlan(TypedDict):
    """VNI, MAC counts, and state of one multihomed VLAN."""

    vni: NotRequired[int]
    local_mac: NotRequired[int]
    remote_mac: NotRequired[int]
    state: NotRequired[str]


class ShowL2vpnEvpnAllActiveMhVlanBriefResult(TypedDict):
    """Multihoming status by VLAN ID."""

    vlans: dict[VlanId, Vlan]


_HEADER = "VLAN VNI Local MAC Remote MAC State"
_ROW = re.compile(rf"(\d+)\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}\s+(.+)")


@register(OS.CISCO_IOSXE, "show l2vpn evpn esi-mlag vlan brief")
@register(OS.CISCO_IOSXE, "show l2vpn evpn all-active-mh vlan brief")
class ShowL2vpnEvpnAllActiveMhVlanBriefParser(
    BaseParser[
        ShowL2vpnEvpnAllActiveMhVlanBriefResult,
        "ShowL2vpnEvpnAllActiveMhVlanBriefResultWithNulls",
    ]
):
    """Parse either spelling of the EVPN VLAN brief command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnAllActiveMhVlanBriefResult:
        """Keep multiword states together after the MAC counters."""
        vlans: dict[str, Vlan] = {}
        for line, starts in table(output, _HEADER, cls.command):
            match = match_columns(_ROW, line, starts)
            vlan, vni, local, remote, state = match.groups()
            entry = Vlan()
            if vni:
                entry["vni"] = int(vni)
            if local:
                entry["local_mac"] = int(local)
            if remote:
                entry["remote_mac"] = int(remote)
            if present(state):
                entry["state"] = state
            add(vlans, vlan, entry, line)
        return {"vlans": vlans}
