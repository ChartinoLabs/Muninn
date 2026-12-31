"""Parse Huawei SmartAX display ont wan-info output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    Location,
    OntId,
    blocks,
    fields,
    insert,
    lines,
    number_or_word,
    ont_header,
    yes_no,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_wan_info import (
        DisplayOntWanInfoResultWithNulls,
    )

WanIndex = Annotated[str, SchemaDoc("WAN connection index.")]


class Wan(TypedDict, total=False):
    """WAN connection, addressing and service settings."""

    name: str
    service_type: str
    connection_type: str
    ipv4_connection_status: str
    ipv4_access_type: str
    ipv4_address: str
    subnet_mask: str
    default_gateway: str
    primary_dns: str
    secondary_dns: str
    manage_vlan: int
    manage_priority: int
    multicast_vlan: int
    nat_switch: str
    option60: bool
    switch: str
    mac_address: str
    priority_policy: str
    l2_encap_type: str
    ipv4_switch: str
    ipv6_switch: str
    prefix: str
    prefix_access_mode: str
    prefix_preferred_time: int | str
    prefix_valid_time: int | str
    ipv6_connection_status: str
    ipv6_address: str
    ipv6_primary_dns: str
    ipv6_secondary_dns: str
    ipv6_multicast_vlan: int
    ipv6_address_status: str
    ipv6_address_access_mode: str
    ipv6_address_preferred_time: int | str
    ipv6_address_valid_time: int | str
    ds_lite_mode: str
    ds_lite_peer_address: str


_WAN_LABELS = {
    "Name": "name",
    "Service type": "service_type",
    "Connection type": "connection_type",
    "IPv4 Connection status": "ipv4_connection_status",
    "Connection status": "ipv4_connection_status",
    "IPv4 access type": "ipv4_access_type",
    "IP access type": "ipv4_access_type",
    "IPv4 address": "ipv4_address",
    "IP": "ipv4_address",
    "Subnet mask": "subnet_mask",
    "Default gateway": "default_gateway",
    "Primary DNS": "primary_dns",
    "Secondary DNS": "secondary_dns",
    "Manage VLAN": "manage_vlan",
    "Manage priority": "manage_priority",
    "Multicast VLAN": "multicast_vlan",
    "NAT switch": "nat_switch",
    "Option60": "option60",
    "Switch": "switch",
    "MAC address": "mac_address",
    "Priority policy": "priority_policy",
    "L2 encap-type": "l2_encap_type",
    "IPv4 switch": "ipv4_switch",
    "IPv6 switch": "ipv6_switch",
    "Prefix": "prefix",
    "Prefix access mode": "prefix_access_mode",
    "Prefix preferred time": "prefix_preferred_time",
    "Prefix valid time": "prefix_valid_time",
    "IPv6 Connection status": "ipv6_connection_status",
    "IPv6 address": "ipv6_address",
    "IPv6 Primary DNS": "ipv6_primary_dns",
    "IPv6 Secondary DNS": "ipv6_secondary_dns",
    "IPv6 Multicast VLAN": "ipv6_multicast_vlan",
    "IPv6 address status": "ipv6_address_status",
    "IPv6 address access mode": "ipv6_address_access_mode",
    "IPv6 address preferred time": "ipv6_address_preferred_time",
    "IPv6 address valid time": "ipv6_address_valid_time",
    "DS-Lite Mode": "ds_lite_mode",
    "DS-Lite peer address": "ds_lite_peer_address",
}


class DisplayOntWanInfoResult(TypedDict):
    """WANs by port, ONT and index."""

    ports: dict[Location, dict[OntId, dict[WanIndex, Wan]]]


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont wan-info (?P<frame>\d+) (?P<slot>\d+) (?P<port>\d+) (?P<ont>\d+)",
    doc_template="display ont wan-info <frame> <slot> <port> <ont>",
)
class DisplayOntWanInfoParser(
    BaseParser[DisplayOntWanInfoResult, "DisplayOntWanInfoResultWithNulls"]
):
    """Parse display ont wan-info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayOntWanInfoResult:
        """Read the reported ont wan info data."""
        rows = lines(output)
        location, ont = ont_header(rows)
        wans: dict[str, Wan] = {}
        for header, body in blocks(rows[2:], r"Index\s*:\s*(\d+)"):
            data = fields(
                body,
                _WAN_LABELS,
                manage_vlan=int,
                manage_priority=int,
                multicast_vlan=int,
                option60=yes_no,
                prefix_preferred_time=number_or_word,
                prefix_valid_time=number_or_word,
                ipv6_multicast_vlan=int,
                ipv6_address_preferred_time=number_or_word,
                ipv6_address_valid_time=number_or_word,
            )
            if not data:
                raise ValueError(f"Missing WAN details: {header[0]}")
            insert(wans, header[1], cast(Wan, data), header[0])
        return {"ports": {location: {ont: wans}}}
