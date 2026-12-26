"""Parse show wireless profile policy detailed <policy> on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import heading
from muninn.parsers.iosxe._wireless_detail import (
    Field,
    number_or_text,
    read_setting,
    settings,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_profile_policy_detailed import (
        ShowWirelessProfilePolicyDetailedResultWithNulls,
    )

AnchorIp = Annotated[str, SchemaDoc("Mobility anchor IP address, mapped to priority.")]


class SwitchingPolicy(TypedDict, total=False):
    """WLAN Switching Policy."""

    flex_central_switching: str
    flex_central_authentication: str
    flex_central_dhcp: str
    flex_nat_pat: str
    flex_central_assoc: str


class FlexPolicy(TypedDict, total=False):
    """WLAN Flex Policy."""

    vlan_based_central_switching: str


class WlanAcl(TypedDict, total=False):
    """WLAN ACL."""

    ipv4_acl: str
    ipv6_acl: str
    layer2_acl: str
    preauth_urlfilter_list: str
    postauth_urlfilter_list: str


class WlanTimeout(TypedDict, total=False):
    """WLAN Timeout."""

    session_timeout: int | str
    idle_timeout: int | str
    idle_threshold: int
    guest_lan_session_timeout: str


class LocalProfiling(TypedDict, total=False):
    """WLAN Local Profiling."""

    subscriber_policy_name: str
    radius_profiling: str
    http_tlv_caching: str
    dhcp_tlv_caching: str


class CtsPolicy(TypedDict, total=False):
    """CTS Policy."""

    inline_tagging: str
    sgacl_enforcement: str
    default_sgt: int


class WlanMobility(TypedDict, total=False):
    """WLAN Mobility."""

    anchor: str


class ReanchoringClassmap(TypedDict, total=False):
    """Classmap name for Reanchoring."""

    reanchoring_classmap_name: str


class ServiceNames(TypedDict, total=False):
    """Ingress and egress QoS service names."""

    ingress_service_name: str
    egress_service_name: str


class Umbrella(TypedDict, total=False):
    """Umbrella information."""

    cisco_umbrella_parameter_map: str
    dhcp_dns_option: str
    mode: str


class Profile(TypedDict, total=False):
    """Associated profile name."""

    profile_name: str


class Accounting(TypedDict, total=False):
    """Accounting list."""

    accounting_list: str


class Dhcp(TypedDict, total=False):
    """DHCP."""

    required: str
    server_address: str


class Opt82(TypedDict, total=False):
    """Opt82."""

    dhcp_opt82_enable: str
    dhcp_opt82_ascii: str
    dhcp_opt82_rid: str
    ap_mac: str
    ssid: str
    ap_eth_mac: str
    ap_name: str
    policy_tag: str
    ap_location: str
    vlan_id: str


class ExclusionList(TypedDict, total=False):
    """Exclusionlist Params."""

    exclusionlist: str
    exclusion_timeout: int | str


class AaaPolicy(TypedDict, total=False):
    """AAA Policy Params."""

    aaa_override: str
    nac: str
    nac_type: str
    aaa_policy_name: str


class WgbPolicy(TypedDict, total=False):
    """WGB Policy Params."""

    broadcast_tagging: str
    client_vlan: str


class MdnsGateway(TypedDict, total=False):
    """mDNS Gateway."""

    mdns_service_policy_name: str


class ProxySettings(TypedDict, total=False):
    """Policy Proxy Settings."""

    arp_proxy_state: str
    ipv6_proxy_state: str


class AirtimeFairness(TypedDict, total=False):
    """Airtime-fairness Profile."""

    atf_policy_2_4ghz: str
    atf_policy_5ghz: str


class ShowWirelessProfilePolicyDetailedResult(TypedDict, total=False):
    """Wireless policy profile settings by section."""

    policy_profile_name: Required[str]
    description: str
    status: str
    vlan: int | str
    multicast_vlan: int
    wireless_management_interface_vlan: int
    multicast_filter: str
    qbss_load: str
    passive_client: str
    et_analytics: str
    static_ip_mobility: str
    avc_visibility: str
    nbar_protocol_discovery: str
    reanchoring: str
    autoqos_mode: str
    call_snooping: str
    hotspot_2_0_server_name: str
    user_private_network: str
    user_private_network_unicast_drop: str
    mobility_anchor_list: dict[AnchorIp, int]
    wlan_switching_policy: SwitchingPolicy
    wlan_flex_policy: FlexPolicy
    wlan_acl: WlanAcl
    wlan_timeout: WlanTimeout
    wlan_local_profiling: LocalProfiling
    cts_policy: CtsPolicy
    wlan_mobility: WlanMobility
    reanchoring_classmap: ReanchoringClassmap
    qos_per_ssid: ServiceNames
    qos_per_client: ServiceNames
    umbrella_information: Umbrella
    tunnel_profile: Profile
    fabric_profile: Profile
    accounting_list: Accounting
    dhcp: Dhcp
    opt82: Opt82
    exclusionlist_params: ExclusionList
    aaa_policy_params: AaaPolicy
    wgb_policy_params: WgbPolicy
    mdns_gateway: MdnsGateway
    policy_proxy_settings: ProxySettings
    airtime_fairness_profile: AirtimeFairness


_LABELS: dict[str, Field] = {
    "Description": "description",
    "Status": "status",
    "VLAN": ("vlan", number_or_text),
    "Multicast VLAN": ("multicast_vlan", int),
    "Wireless management interface VLAN": ("wireless_management_interface_vlan", int),
    "Multicast Filter": "multicast_filter",
    "QBSS Load": "qbss_load",
    "Passive Client": "passive_client",
    "ET-Analytics": "et_analytics",
    "StaticIP Mobility": "static_ip_mobility",
    "AVC VISIBILITY": "avc_visibility",
    "NBAR Protocol Discovery": "nbar_protocol_discovery",
    "Reanchoring": "reanchoring",
    "Autoqos Mode": "autoqos_mode",
    "Call Snooping": "call_snooping",
    "Hotspot 2.0 Server name": "hotspot_2_0_server_name",
    "User Private Network": "user_private_network",
    "User Private Network Unicast Drop": "user_private_network_unicast_drop",
}

_SECTIONS: dict[str, tuple[str, dict[str, Field]]] = {
    "WLAN Switching Policy": (
        "wlan_switching_policy",
        {
            "Flex Central Switching": "flex_central_switching",
            "Flex Central Authentication": "flex_central_authentication",
            "Flex Central DHCP": "flex_central_dhcp",
            "Flex NAT PAT": "flex_nat_pat",
            "Flex Central Assoc": "flex_central_assoc",
        },
    ),
    "WLAN Flex Policy": (
        "wlan_flex_policy",
        {
            "VLAN based Central Switching": "vlan_based_central_switching",
        },
    ),
    "WLAN ACL": (
        "wlan_acl",
        {
            "IPv4 ACL": "ipv4_acl",
            "IPv6 ACL": "ipv6_acl",
            "Layer2 ACL": "layer2_acl",
            "Preauth urlfilter list": "preauth_urlfilter_list",
            "Postauth urlfilter list": "postauth_urlfilter_list",
        },
    ),
    "WLAN Timeout": (
        "wlan_timeout",
        {
            "Session Timeout": ("session_timeout", number_or_text),
            "Idle Timeout": ("idle_timeout", number_or_text),
            "Idle Threshold": ("idle_threshold", int),
            "Guest LAN Session Timeout": "guest_lan_session_timeout",
        },
    ),
    "WLAN Local Profiling": (
        "wlan_local_profiling",
        {
            "Subscriber Policy Name": "subscriber_policy_name",
            "RADIUS Profiling": "radius_profiling",
            "HTTP TLV caching": "http_tlv_caching",
            "DHCP TLV caching": "dhcp_tlv_caching",
        },
    ),
    "CTS Policy": (
        "cts_policy",
        {
            "Inline Tagging": "inline_tagging",
            "SGACL Enforcement": "sgacl_enforcement",
            "Default SGT": ("default_sgt", int),
        },
    ),
    "WLAN Mobility": (
        "wlan_mobility",
        {
            "Anchor": "anchor",
        },
    ),
    "Classmap name for Reanchoring": (
        "reanchoring_classmap",
        {
            "Reanchoring Classmap Name": "reanchoring_classmap_name",
        },
    ),
    "QOS per SSID": (
        "qos_per_ssid",
        {
            "Ingress Service Name": "ingress_service_name",
            "Egress Service Name": "egress_service_name",
        },
    ),
    "QOS per Client": (
        "qos_per_client",
        {
            "Ingress Service Name": "ingress_service_name",
            "Egress Service Name": "egress_service_name",
        },
    ),
    "Umbrella information": (
        "umbrella_information",
        {
            "Cisco Umbrella Parameter Map": "cisco_umbrella_parameter_map",
            "DHCP DNS Option": "dhcp_dns_option",
            "Mode": "mode",
        },
    ),
    "Tunnel Profile": (
        "tunnel_profile",
        {
            "Profile Name": "profile_name",
        },
    ),
    "Fabric Profile": (
        "fabric_profile",
        {
            "Profile Name": "profile_name",
        },
    ),
    "Accounting list": (
        "accounting_list",
        {
            "Accounting List": "accounting_list",
        },
    ),
    "DHCP": (
        "dhcp",
        {
            "required": "required",
            "server address": "server_address",
        },
    ),
    "Opt82": (
        "opt82",
        {
            "DhcpOpt82Enable": "dhcp_opt82_enable",
            "DhcpOpt82Ascii": "dhcp_opt82_ascii",
            "DhcpOpt82Rid": "dhcp_opt82_rid",
            "APMAC": "ap_mac",
            "SSID": "ssid",
            "AP_ETHMAC": "ap_eth_mac",
            "APNAME": "ap_name",
            "POLICY TAG": "policy_tag",
            "AP_LOCATION": "ap_location",
            "VLAN_ID": "vlan_id",
        },
    ),
    "Exclusionlist Params": (
        "exclusionlist_params",
        {
            "Exclusionlist": "exclusionlist",
            "Exclusion Timeout": ("exclusion_timeout", number_or_text),
        },
    ),
    "AAA Policy Params": (
        "aaa_policy_params",
        {
            "AAA Override": "aaa_override",
            "NAC": "nac",
            "NAC Type": "nac_type",
            "AAA Policy name": "aaa_policy_name",
        },
    ),
    "WGB Policy Params": (
        "wgb_policy_params",
        {
            "Broadcast Tagging": "broadcast_tagging",
            "Client VLAN": "client_vlan",
        },
    ),
    "mDNS Gateway": (
        "mdns_gateway",
        {
            "mDNS Service Policy name": "mdns_service_policy_name",
        },
    ),
    "Policy Proxy Settings": (
        "policy_proxy_settings",
        {
            "ARP Proxy State": "arp_proxy_state",
            "IPv6 Proxy State": "ipv6_proxy_state",
        },
    ),
    "Airtime-fairness Profile": (
        "airtime_fairness_profile",
        {
            "2.4Ghz ATF Policy": "atf_policy_2_4ghz",
            "5Ghz ATF Policy": "atf_policy_5ghz",
        },
    ),
}


@register(
    OS.CISCO_IOSXE,
    r"show wireless profile policy detailed (?P<policy>[^\s|]+)",
    doc_template="show wireless profile policy detailed <policy>",
)
class ShowWirelessProfilePolicyDetailedParser(
    BaseParser[
        ShowWirelessProfilePolicyDetailedResult,
        "ShowWirelessProfilePolicyDetailedResultWithNulls",
    ]
):
    """Parse show wireless profile policy detailed <policy>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessProfilePolicyDetailedResult:
        """Read the CLI output."""
        lines = Lines(output, r"show wireless profile policy detailed [^\s|]+")
        name = lines.expect(r"Policy Profile Name\s*:\s*(.+)")[1]
        result: dict = {"policy_profile_name": name}
        seen: set[str] = set()
        while lines.next_line:
            line = lines.rows.popleft()
            if line in _SECTIONS:
                key, labels = _SECTIONS[line]
                add(result, key, settings(lines, labels), line)
            elif line == "Mobility Anchor List":
                heading(lines, "IP Address Priority")
                add(result, "mobility_anchor_list", {}, line)
            elif line in {"IPv4 Flow Monitors", "IPv6 Flow Monitors"}:
                # Both directions have headings only.
                lines.take("Ingress")
                lines.take("Egress")
            elif line != "Calendar Profile":
                read_setting(line, _LABELS, result, seen)
        return cast(ShowWirelessProfilePolicyDetailedResult, result)
