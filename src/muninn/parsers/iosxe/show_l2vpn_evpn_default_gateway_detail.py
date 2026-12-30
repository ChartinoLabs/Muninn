"""Parse IOS-XE 'show l2vpn evpn default-gateway detail' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    Fields,
    add,
    identifier,
    interface,
    present,
    read_field,
    records,
)
from muninn.parsers.iosxe.show_l2vpn_evpn_default_gateway import (
    GatewayAddress,
    GatewaySource,
    MacAddress,
)
from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_default_gateway_detail import (
        ShowL2vpnEvpnDefaultGatewayDetailResultWithNulls,
    )


class GatewayDetail(TypedDict):
    """Gateway attributes, including any printed validity marker."""

    valid: NotRequired[str]
    vlan: NotRequired[int]
    ethernet_tag_id: NotRequired[int]
    label: NotRequired[str]


class ShowL2vpnEvpnDefaultGatewayDetailResult(TypedDict):
    """Default gateway details by EVI, IP address, MAC address, and source."""

    evis: dict[
        Evi,
        dict[GatewayAddress, dict[MacAddress, dict[GatewaySource, GatewayDetail]]],
    ]


def _source(value: str) -> tuple[str, str]:
    """Separate the label or VNI from the interface or address after it."""
    label, address = value.split()
    if INTERFACE_NAME_RE.fullmatch(address):
        address = interface(address)
    else:
        ip_address(address)
    return label, address


_FIELDS: Fields = {
    "EVPN Instance": ("evi", str),
    "Vlan": ("vlan", int),
    "MAC Address": ("mac", str),
    "Ethernet Tag ID": ("ethernet_tag_id", int),
    "Source": ("source", str),
}


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn default-gateway (?:evi (?P<evi>\d+)"
    r"|bridge-domain (?P<bridge_domain>\d+)|vlan (?P<vlan>\d+)) detail",
    doc_template=(
        "show l2vpn evpn default-gateway "
        "(evi <evi> | bridge-domain <bridge-domain> | vlan <vlan>) detail"
    ),
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn default-gateway detail")
class ShowL2vpnEvpnDefaultGatewayDetailParser(
    BaseParser[
        ShowL2vpnEvpnDefaultGatewayDetailResult,
        "ShowL2vpnEvpnDefaultGatewayDetailResultWithNulls",
    ]
):
    """Parse default gateway advertisements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnDefaultGatewayDetailResult:
        """Read default gateway advertisements."""
        result = ShowL2vpnEvpnDefaultGatewayDetailResult(evis={})
        for header, body in records(output, "Default Gateway Address:"):
            match = re.fullmatch(
                r"Default Gateway Address:\s+(\S+)(?: \(([^)]+)\))?", header
            )
            if not match:
                raise ValueError(f"Invalid gateway address: {header}")
            try:
                ip_address(match[1])
            except ValueError as exc:
                raise ValueError(f"Invalid gateway address: {header}") from exc
            values: dict[str, object] = {}
            for row in body:
                read_field(values, _FIELDS, row)
            evi = identifier(values, "evi", body)
            mac = identifier(values, "mac", body)
            if not evi.isdecimal() or not MAC_ADDRESS_RE.fullmatch(mac):
                raise ValueError(f"Invalid gateway identifiers: {body}")
            try:
                label, source = _source(str(values.pop("source", "")))
            except ValueError as exc:
                raise ValueError(f"Invalid gateway source: {body}") from exc
            if present(label):
                values["label"] = label
            entry = cast(GatewayDetail, values)
            if match[2] and present(match[2]):
                entry["valid"] = match[2]
            macs = result["evis"].setdefault(evi, {}).setdefault(match[1], {})
            add(macs.setdefault(mac, {}), source, entry, header)
        return result
