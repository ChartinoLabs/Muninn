"""Parse IOS-XE 'show l2vpn evpn default-gateway' output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, cells, interface, lines, present, table_rows
from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import Evi, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_default_gateway import (
        ShowL2vpnEvpnDefaultGatewayResultWithNulls,
    )

GatewayAddress = Annotated[str, SchemaDoc("Default gateway IP address.")]
MacAddress = Annotated[str, SchemaDoc("Default gateway MAC address.")]


GatewaySource = Annotated[
    str, SchemaDoc("Local interface or remote address advertising the gateway.")
]


class GatewayEntry(TypedDict):
    """Validity and VLAN of a default gateway advertisement."""

    valid: NotRequired[str]
    vlan: NotRequired[int]


class ShowL2vpnEvpnDefaultGatewayResult(TypedDict):
    """Gateway advertisements by EVI, IP address, MAC address, and source."""

    evis: dict[
        Evi,
        dict[GatewayAddress, dict[MacAddress, dict[GatewaySource, GatewayEntry]]],
    ]


def _gateway(line: str, starts: list[int]) -> tuple[str, str, str, str, GatewayEntry]:
    try:
        tokens = line.split()
        valid, address, evi, vlan, mac, source = (
            tokens if len(tokens) == len(starts) else cells(line, starts)
        )
        ip_address(address)
        if (
            not evi.isdecimal()
            or not MAC_ADDRESS_RE.fullmatch(mac)
            or len(valid.split()) > 1
            or not present(source)
            or len(source.split()) > 1
        ):
            raise ValueError
        entry = GatewayEntry()
        if present(valid):
            entry["valid"] = valid
        if present(vlan):
            entry["vlan"] = int(vlan)
        if INTERFACE_NAME_RE.fullmatch(source):
            source = interface(source)
    except ValueError as exc:
        raise ValueError(f"Invalid default gateway: {line}") from exc
    return evi, address, mac, source, entry


@register(OS.CISCO_IOSXE, "show l2vpn evpn default-gateway")
class ShowL2vpnEvpnDefaultGatewayParser(
    BaseParser[
        ShowL2vpnEvpnDefaultGatewayResult, "ShowL2vpnEvpnDefaultGatewayResultWithNulls"
    ]
):
    """Parse the EVPN default gateway table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnDefaultGatewayResult:
        """Keep each source advertising the same default gateway address."""
        rows = lines(output, aligned=True)
        header = next(rows, "")
        if (
            " ".join(header.split())
            != "Valid Default Gateway Address EVI VLAN MAC Address Source"
        ):
            raise ValueError("Missing EVPN default gateway header")
        result = ShowL2vpnEvpnDefaultGatewayResult(evis={})
        starts = [
            header.index(key)
            for key in ("Valid", "Default", "EVI", "VLAN", "MAC", "Source")
        ]
        for line in table_rows(rows, starts[2]):
            evi, address, mac, source, entry = _gateway(line, starts)
            macs = result["evis"].setdefault(evi, {}).setdefault(address, {})
            add(macs.setdefault(mac, {}), source, entry, line)
        if not result["evis"]:
            raise ValueError("No EVPN default gateways")
        return result
