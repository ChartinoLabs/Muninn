"""Parse IOS-XE 'show l2vpn evpn esi-mlag mac ip' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, interface, lines, present, wrapped_rows
from muninn.parsers.iosxe._l2route import HostIp, MacAddress, table
from muninn.parsers.iosxe._mpls import PLACEHOLDER
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_esi_mlag_mac_ip import (
        ShowL2vpnEvpnEsiMlagMacIpResultWithNulls,
    )


class Binding(TypedDict):
    """Interface and neighbor advertising a host binding."""

    interface: NotRequired[str]
    neighbor_ip: NotRequired[str]


class ShowL2vpnEvpnEsiMlagMacIpResult(TypedDict):
    """ESI-MLAG bindings by VLAN, MAC address, and IP address."""

    vlans: dict[VlanId, dict[MacAddress, dict[HostIp, Binding]]]


_ROW = re.compile(
    rf"(\d+)\s+({MAC_ADDRESS})\s+(\S+)"
    rf"(?:\s+({INTERFACE_NAME}|{PLACEHOLDER}))?(?:\s+(\S+))?"
)


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn esi-mlag mac ip vlan (?P<vlan>\d+)",
    doc_template="show l2vpn evpn esi-mlag mac ip vlan <vlan>",
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn esi-mlag mac ip")
class ShowL2vpnEvpnEsiMlagMacIpParser(
    BaseParser[
        ShowL2vpnEvpnEsiMlagMacIpResult, "ShowL2vpnEvpnEsiMlagMacIpResultWithNulls"
    ]
):
    """Parse ESI-MLAG host bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.LAG, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnEsiMlagMacIpResult:
        """Read ESI-MLAG host bindings."""
        result = ShowL2vpnEvpnEsiMlagMacIpResult(vlans={})
        # The narrow layout's dashed rule spans both IP and Interface.
        header = next(lines(output, aligned=True), "")
        starts = [
            m.start()
            for m in re.finditer(r"\b(?:VLAN|MAC|IP|Interface|Neighbor)\b", header)
        ][:5]
        rows = table(output, "VLAN MAC IP Interface Neighbor IP", cls.command)
        for row, _ in wrapped_rows(((line, starts) for line, _ in rows), 3, 4):
            match = _ROW.fullmatch(row.strip())
            if not match:
                raise ValueError(f"Invalid ESI-MLAG binding: {row}")
            vlan, mac, host, port, neighbor = match.groups()
            entry = Binding()
            if port and present(port):
                entry["interface"] = interface(port)
            try:
                ip_address(host)
                if neighbor and present(neighbor):
                    ip_address(neighbor)
                    entry["neighbor_ip"] = neighbor
            except ValueError as exc:
                raise ValueError(f"Invalid ESI-MLAG binding: {row}") from exc
            hosts = result["vlans"].setdefault(vlan, {}).setdefault(mac, {})
            add(hosts, host, entry, row)
        return result
