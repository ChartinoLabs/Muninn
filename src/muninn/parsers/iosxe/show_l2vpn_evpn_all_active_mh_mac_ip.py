"""Parse IOS-XE 'show l2vpn evpn all-active-mh mac ip' output."""

import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, interface, lines, present
from muninn.parsers.iosxe._l2route import HostIp, MacAddress
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._mpls import PLACEHOLDER
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_all_active_mh_mac_ip import (
        ShowL2vpnEvpnAllActiveMhMacIpResultWithNulls,
    )


class Binding(TypedDict):
    """Local interface and neighbor for a MAC/IP binding."""

    interface: NotRequired[str]
    neighbor_ip: NotRequired[str]


class ShowL2vpnEvpnAllActiveMhMacIpResult(TypedDict):
    """Bindings by VLAN, MAC address, and host IP address."""

    vlans: dict[VlanId, dict[MacAddress, dict[HostIp, Binding]]]


_HEADER = re.compile(r"(VLAN)\s+(MAC)\s+(IP)\s+(Interface)\s+(Neighbor IP)")
_ROW = re.compile(
    rf"(\d+)\s+({MAC_ADDRESS})\s+([\da-fA-F.:]+)"
    rf"(?:\s+({INTERFACE_NAME}|{PLACEHOLDER}))?(?:\s+({IPV4_ADDRESS}|{PLACEHOLDER}))?"
)


def _bindings(output: str) -> Iterator[re.Match[str]]:
    rows = (line.expandtabs() for line in lines(output, aligned=True))
    heading = next(rows, "")
    header = _HEADER.fullmatch(heading)
    if not header:
        raise ValueError(f"Invalid EVPN binding header: {heading}")
    divider = next(rows, "")
    if not re.fullmatch(r"-+(?:\s+-+){3,4}", divider):
        raise ValueError(f"Invalid EVPN binding divider: {divider}")
    # The narrower capture has no divider between IP and Interface.
    starts = [header.start(i) for i in range(1, 6)]
    pending = ""
    for line in rows:
        if pending and len(line) - len(line.lstrip()) >= starts[3]:
            pending += " " + line.lstrip()
        else:
            if pending:
                yield match_columns(_ROW, pending, starts)
            pending = line
    if not pending:
        raise ValueError("No EVPN bindings")
    yield match_columns(_ROW, pending, starts)


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn all-active-mh mac ip vlan (?P<vlan>\d+)",
    doc_template="show l2vpn evpn all-active-mh mac ip vlan <vlan>",
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn all-active-mh mac ip")
class ShowL2vpnEvpnAllActiveMhMacIpParser(
    BaseParser[
        ShowL2vpnEvpnAllActiveMhMacIpResult,
        "ShowL2vpnEvpnAllActiveMhMacIpResultWithNulls",
    ]
):
    """Parse EVPN all-active multihoming bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnAllActiveMhMacIpResult:
        """Preserve each host address as printed, including IPv6 spelling."""
        result = ShowL2vpnEvpnAllActiveMhMacIpResult(vlans={})
        for match in _bindings(output):
            line = match[0]
            vlan, mac, host, port, neighbor = match.groups("")
            entry = Binding()
            try:
                ip_address(host)
                if present(neighbor):
                    ip_address(neighbor)
                    entry["neighbor_ip"] = neighbor
            except ValueError as exc:
                raise ValueError(f"Invalid EVPN binding address: {line}") from exc
            if present(port):
                entry["interface"] = interface(port)
            hosts = result["vlans"].setdefault(vlan, {}).setdefault(mac, {})
            add(hosts, host, entry, line)
        return result
