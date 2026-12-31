"""Parse 'show interface detailed <name>' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    assign,
    dotted,
    interface,
    lines,
    number_or_text,
    present,
    put,
    settings,
    yes_no,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_interface_detailed import (
        ShowInterfaceDetailedResultWithNulls,
    )


class Address(TypedDict, total=False):
    """IPv6 address or gateway and neighbor state."""

    address: str
    mac_address: str
    state: str


class Interface(TypedDict, total=False):
    """Interface addressing, ports, and DHCP settings."""

    mac_address: str
    ip_address: str
    ip_netmask: str
    ip_gateway: str
    external_nat_ip_state: str
    external_nat_ip_address: str
    vlan: int | str
    quarantine_vlan: int | str
    nas_identifier: str
    active_physical_port: str
    primary_physical_port: str
    backup_physical_port: str
    dhcp_proxy_mode: str
    primary_dhcp_server: str
    secondary_dhcp_server: str
    dhcp_option_82: str
    dhcp_option_82_bridge_mode_insertion: str
    dhcp_option_6_opendns_override: str
    ipv4_acl: str
    mdns_profile_name: str
    ap_manager: bool
    guest_interface: bool
    three_g_vlan: str
    l2_multicast: str
    url_acl: str
    ipv6_acl: str
    link_local_ipv6: Address
    ipv6: Address
    ipv6_gateway: Address
    primary_ipv6: Address
    primary_ipv6_gateway: Address


class ShowInterfaceDetailedResult(TypedDict):
    """Interface details keyed by the printed name."""

    interfaces: dict[InterfaceName, Interface]


_LABELS: dict[str, Field] = {
    "MAC Address": "mac_address",
    "IP Address": "ip_address",
    "IP Netmask": "ip_netmask",
    "IP Gateway": "ip_gateway",
    "External NAT IP State": "external_nat_ip_state",
    "External NAT IP Address": "external_nat_ip_address",
    "VLAN": ("vlan", number_or_text),
    "Quarantine-vlan": ("quarantine_vlan", number_or_text),
    "NAS-Identifier": "nas_identifier",
    "Active Physical Port": "active_physical_port",
    "Primary Physical Port": "primary_physical_port",
    "Backup Physical Port": "backup_physical_port",
    "DHCP Proxy Mode": "dhcp_proxy_mode",
    "Primary DHCP Server": "primary_dhcp_server",
    "Secondary DHCP Server": "secondary_dhcp_server",
    "DHCP Option 82": "dhcp_option_82",
    "DHCP Option 82 bridge mode insertion": "dhcp_option_82_bridge_mode_insertion",
    "DHCP Option 6 Opendns Override": "dhcp_option_6_opendns_override",
    "IPv4 ACL": "ipv4_acl",
    "mDNS Profile Name": "mdns_profile_name",
    "AP Manager": ("ap_manager", yes_no),
    "Guest Interface": ("guest_interface", yes_no),
    "3G VLAN": "three_g_vlan",
    "L2 Multicast": "l2_multicast",
    "URL ACL": "url_acl",
    "IPv6 ACL": "ipv6_acl",
}

_IPV6 = {
    "Link Local IPv6 Address": "link_local_ipv6",
    "IPv6 Address": "ipv6",
    "Primary IPv6 Address": "primary_ipv6",
    "IPv6 Gateway": "ipv6_gateway",
    "Primary IPv6 Gateway": "primary_ipv6_gateway",
}


def _address(rows: list[str], label: str, value: str, row: str) -> dict:
    entry: dict = {}
    assign(entry, "address", value, row)
    if (
        label.endswith("Gateway")
        and rows
        and dotted(rows[0])[0] == label + " Mac Address"
    ):
        mac = rows.pop(0)
        assign(entry, "mac_address", dotted(mac)[1], mac)
    if rows and dotted(rows[0])[0] == "STATE":
        state = rows.pop(0)
        assign(entry, "state", dotted(state)[1], state)
    return entry


@register(
    OS.CISCO_AIREOS,
    r"show interface detailed (?P<name>[^\s|]+)",
    doc_template="show interface detailed <name>",
)
class ShowInterfaceDetailedParser(
    BaseParser[ShowInterfaceDetailedResult, "ShowInterfaceDetailedResultWithNulls"]
):
    """Parse 'show interface detailed <name>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceDetailedResult:
        """Associate each STATE row with the IPv6 entry just above it."""
        rows = lines(output)
        label, name = dotted(rows.pop(0))
        if label != "Interface Name" or not present(name):
            raise ValueError(f"Missing interface name: {label} {name}")
        addresses: dict = {}
        fields = []
        while rows:
            row = rows.pop(0)
            if row.strip() == "DHCP Option 82 bridge":
                # The management display truncates this label before the dot leader.
                continue
            label, value = dotted(row)
            if label in _IPV6:
                put(addresses, _IPV6[label], _address(rows, label, value, row), row)
            else:
                fields.append(row)
        entry = settings(fields, _LABELS)
        entry.update({k: v for k, v in addresses.items() if v})
        if not entry:
            raise ValueError(f"Missing interface details for {name}")
        return {"interfaces": {interface(name): cast(Interface, entry)}}
