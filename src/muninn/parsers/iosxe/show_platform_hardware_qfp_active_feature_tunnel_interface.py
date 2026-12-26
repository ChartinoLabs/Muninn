"""Parse IOS-XE QFP tunnel interface information."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, named_blocks
from muninn.parsers.iosxe._qfp_fields import fields
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_tunnel_interface import (  # noqa: E501
        ShowQfpTunnelInterfaceResultWithNulls,
    )


class GeneralInterfaceInfo(TypedDict, total=False):
    """Interface handles, hash indices, and PPE addresses."""

    platform_interface_handle: int
    qfp_interface_handle: int
    qfp_complex: int
    rx_uidb: int
    tx_uidb: int
    hash_index: str
    hash_element_ppe_addr: str
    esp_hash_element_ppe_addr: str
    ah_hash_element_ppe_addr: str
    udp_hash_element_ppe_addr: str
    output_sb_ppe_addr: str
    decap_chk_sb_ppe_addr: str
    dmvpn_sb_ppe_addr_input: str
    dmvpn_sb_ppe_addr_output: str
    sgre_input_sb_ppe_addr: str
    l2tpoipv6_input_sb_ppe_addr: str
    sgre_client_tunnel_output_sb_ppe_addr: str
    hash_index_v6: str
    hash_element_ppe_addr_v6: str
    p2padj_output_sb_ppe_addr: str


class TunnelConfig(TypedDict, total=False):
    """Tunnel endpoints, forwarding attributes, and cookie settings."""

    mode: str
    src_ip: str
    dest_ip: str
    ipv4_intf_vrf: int
    tun_vrf: int
    tun_vrf_egress: int
    key: int
    flags: str
    app_id: str
    app_data: int
    ttl: int
    tos: int
    tunnel_protection: bool | str
    virtual_mac: str
    lport: int
    rport: int
    tunnel_enable_entropy: bool | str
    remote_session_id: int
    vlan_id_for_l2tpoipv6: int
    remote_cookie_size: int
    local_cookie_size: int
    local_cookie_secondary_size: int
    remote_cookie_low: int
    remote_cookie_high: int
    local_cookie_low: int
    local_cookie_high: int
    local_cookie_secondary_low: int
    local_cookie_secondary_high: int
    native_vlan_id: int
    tunnel_enable_nhrp_galcheck: bool | str
    path_mtu_discovery: bool | str
    path_mtu_discovery_mpls_ip_only: bool | str


class Tunnel(TypedDict):
    """QFP interface information and optional configuration."""

    general_interface_info: GeneralInterfaceInfo
    config: NotRequired[TunnelConfig]


class ShowQfpTunnelInterfaceResult(TypedDict):
    """Tunnels by interface name."""

    interfaces: dict[InterfaceName, Tunnel]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature tunnel interface "
    rf"(?P<interface>{PORT_ARGUMENT})",
    doc_template="show platform hardware qfp active "
    "feature tunnel interface <interface>",
)
class ShowQfpTunnelInterfaceParser(
    BaseParser[ShowQfpTunnelInterfaceResult, "ShowQfpTunnelInterfaceResultWithNulls"]
):
    """Parse QFP tunnel interface information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpTunnelInterfaceResult:
        """Keep address formatting, including unprefixed hexadecimal zeros."""
        sections = named_blocks(
            cli_lines(output), re.compile(r"(General interface info|Config):")
        )
        lines = Lines.from_rows(sections.get("General interface info", []))
        name = lines.expect(r"Interface name:\s+(\S+)")[1]
        # The DMVPN row prints the common label only before the input address.
        info = [
            row.replace(" output:", " DMVPN sb ppe addr output:")
            if row.startswith("DMVPN sb ppe addr input:")
            else row
            for row in lines.rows
        ]
        tunnel = Tunnel(general_interface_info=fields(info, GeneralInterfaceInfo))
        if "Config" in sections:
            tunnel["config"] = fields(sections["Config"], TunnelConfig)
        return {
            "interfaces": {canonical_interface_name(name, os=OS.CISCO_IOSXE): tunnel}
        }
