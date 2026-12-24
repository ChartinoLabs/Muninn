"""Parse IOS-XE 'show l2vpn evpn mac' output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import Evi, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_mac import EvpnTableWithNulls


AdvertisedAddress = Annotated[
    str,
    SchemaDoc("Advertised MAC address in the MAC table or IP address in the IP table."),
]


class MacEntry(TypedDict):
    """EVPN forwarding information."""

    vlan: NotRequired[int]
    bridge_domain: NotRequired[int]
    esi: NotRequired[str]
    ether_tag: NotRequired[int]
    mac_address: NotRequired[str]
    next_hops: list[str]


class EvpnTable(TypedDict):
    """Entries by EVI and advertised address."""

    evis: dict[Evi, dict[AdvertisedAddress, MacEntry]]


def _present(value: str) -> bool:
    return value.lower() not in {"-", "n/a", "none"}


def _add_hop(entry: MacEntry, hop: str) -> None:
    if _present(hop):
        if INTERFACE_NAME_RE.fullmatch(hop):
            hop = canonical_interface_name(hop, os=OS.CISCO_IOSXE)
        entry["next_hops"].append(hop)


def _entry(fields: list[str], domain: str) -> MacEntry:
    entry: MacEntry = {"next_hops": []}
    _add_hop(entry, fields[-1])
    if _present(fields[2]):
        if domain == "VLAN":
            entry["vlan"] = int(fields[2])
        else:
            entry["bridge_domain"] = int(fields[2])
    if MAC_ADDRESS_RE.fullmatch(fields[0]):
        if _present(fields[3]):
            entry["esi"] = fields[3]
        if _present(fields[4]):
            entry["ether_tag"] = int(fields[4])
    elif _present(fields[3]):
        entry["mac_address"] = fields[3]
    return entry


def parse_evpn_table(output: str, *, address_type: str) -> EvpnTable:
    """Collect MAC or IP advertisements and their wrapped next hops."""
    evis: dict[str, dict[str, MacEntry]] = {}
    domain = ""
    hop_column = 0
    entry = None
    width = 6 if address_type == "MAC" else 5
    for line in output.splitlines():
        fields = line.split()
        if fields[:3] == [address_type, "Address", "EVI"]:
            if len(fields) < 4 or fields[3] not in {"BD", "VLAN"}:
                raise ValueError(f"Invalid EVPN header: {line}")
            domain = fields[3]
            hop_column = line.index("Next Hop")
            entry = None
        elif (
            domain
            and fields
            and len(line) - len(line.lstrip()) == hop_column
            and not fields[0].endswith(("#", ">"))
        ):
            if entry is None or len(fields) != 1:
                raise ValueError(f"Invalid EVPN continuation: {line}")
            _add_hop(entry, fields[0])
        elif domain and fields and _is_address(fields[0], address_type):
            if len(fields) != width or not fields[1].isdecimal():
                raise ValueError(f"Malformed EVPN row: {line}")
            entry = _entry(fields, domain)
            addresses = evis.setdefault(fields[1], {})
            if fields[0] in addresses:
                raise ValueError(f"Repeated EVPN advertisement: {line}")
            addresses[fields[0]] = entry
    if not evis:
        raise ValueError("No EVPN advertisements")
    return {"evis": evis}


def _is_address(value: str, address_type: str) -> bool:
    if address_type == "MAC":
        return bool(MAC_ADDRESS_RE.fullmatch(value))
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


@register(OS.CISCO_IOSXE, r"show l2vpn evpn mac vlan (?P<vlan>\d+)")
@register(OS.CISCO_IOSXE, r"show l2vpn evpn mac evi (?P<evi>\d+)")
@register(OS.CISCO_IOSXE, r"show l2vpn evpn mac bridge-domain (?P<bridge_domain>\d+)")
@register(OS.CISCO_IOSXE, "show l2vpn evpn mac")
class ShowL2vpnEvpnMacParser(BaseParser[EvpnTable, "EvpnTableWithNulls"]):
    """Parse EVPN MAC advertisements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> EvpnTable:
        """Read the MAC table."""
        return parse_evpn_table(output, address_type="MAC")
