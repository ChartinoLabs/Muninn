"""Common BGP router header and summary counter names on SR OS."""

import re
from typing import Annotated

from muninn.parsers.nokia_sros._router_table import match_row
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

BgpCounter = Annotated[
    str, SchemaDoc("BGP counter name in lowercase with words separated by underscores.")
]


# Maps display labels to normalized counter key names
COUNTER_KEYS = {
    "Total IPv4 Remote Rts": "total_ipv4_remote_routes",
    "Total IPv4 Rem. Active Rts": "total_ipv4_remote_active_routes",
    "Total IPv6 Remote Rts": "total_ipv6_remote_routes",
    "Total IPv6 Rem. Active Rts": "total_ipv6_remote_active_routes",
    "Total IPv4 Backup Rts": "total_ipv4_backup_routes",
    "Total IPv6 Backup Rts": "total_ipv6_backup_routes",
    "Total LblIpv4 Rem Rts": "total_labeled_ipv4_remote_routes",
    "Total LblIpv4 Rem. Act Rts": "total_labeled_ipv4_remote_active_routes",
    "Total LblIpv6 Rem Rts": "total_labeled_ipv6_remote_routes",
    "Total LblIpv6 Rem. Act Rts": "total_labeled_ipv6_remote_active_routes",
    "Total LblIpv4 Bkp Rts": "total_labeled_ipv4_backup_routes",
    "Total LblIpv6 Bkp Rts": "total_labeled_ipv6_backup_routes",
    "Total Supressed Rts": "total_suppressed_routes",
    "Total Hist. Rts": "total_history_routes",
    "Total Decay Rts": "total_decay_routes",
    "Total VPN-IPv4 Rem. Rts": "total_vpn_ipv4_remote_routes",
    "Total VPN-IPv4 Rem. Act. Rts": "total_vpn_ipv4_remote_active_routes",
    "Total VPN-IPv6 Rem. Rts": "total_vpn_ipv6_remote_routes",
    "Total VPN-IPv6 Rem. Act. Rts": "total_vpn_ipv6_remote_active_routes",
    "Total VPN-IPv4 Bkup Rts": "total_vpn_ipv4_backup_routes",
    "Total VPN-IPv6 Bkup Rts": "total_vpn_ipv6_backup_routes",
    "Total VPN Local Rts": "total_vpn_local_routes",
    "Total VPN Supp. Rts": "total_vpn_suppressed_routes",
    "Total VPN Hist. Rts": "total_vpn_history_routes",
    "Total VPN Decay Rts": "total_vpn_decay_routes",
    "Total MVPN-IPv4 Rem Rts": "total_mvpn_ipv4_remote_routes",
    "Total MVPN-IPv4 Rem Act Rts": "total_mvpn_ipv4_remote_active_routes",
    "Total MVPN-IPv6 Rem Rts": "total_mvpn_ipv6_remote_routes",
    "Total MVPN-IPv6 Rem Act Rts": "total_mvpn_ipv6_remote_active_routes",
    "Total MDT-SAFI Rem Rts": "total_mdt_safi_remote_routes",
    "Total MDT-SAFI Rem Act Rts": "total_mdt_safi_remote_active_routes",
    "Total McIPv4 Remote Rts": "total_multicast_ipv4_remote_routes",
    "Total McIPv4 Rem. Active Rts": "total_multicast_ipv4_remote_active_routes",
    "Total McIPv6 Remote Rts": "total_multicast_ipv6_remote_routes",
    "Total McIPv6 Rem. Active Rts": "total_multicast_ipv6_remote_active_routes",
    "Total McVpnIPv4 Rem Rts": "total_multicast_vpn_ipv4_remote_routes",
    "Total McVpnIPv4 Rem Act Rts": "total_multicast_vpn_ipv4_remote_active_routes",
    "Total McVpnIPv6 Rem Rts": "total_multicast_vpn_ipv6_remote_routes",
    "Total McVpnIPv6 Rem Act Rts": "total_multicast_vpn_ipv6_remote_active_routes",
    "Total EVPN Rem Rts": "total_evpn_remote_routes",
    "Total EVPN Rem Act Rts": "total_evpn_remote_active_routes",
    "Total L2-VPN Rem. Rts": "total_l2vpn_remote_routes",
    "Total L2VPN Rem. Act. Rts": "total_l2vpn_remote_active_routes",
    "Total MSPW Rem Rts": "total_mspw_remote_routes",
    "Total MSPW Rem Act Rts": "total_mspw_remote_active_routes",
    "Total RouteTgt Rem Rts": "total_route_target_remote_routes",
    "Total RouteTgt Rem Act Rts": "total_route_target_remote_active_routes",
    "Total FlowIpv4 Rem Rts": "total_flowspec_ipv4_remote_routes",
    "Total FlowIpv4 Rem Act Rts": "total_flowspec_ipv4_remote_active_routes",
    "Total FlowIpv6 Rem Rts": "total_flowspec_ipv6_remote_routes",
    "Total FlowIpv6 Rem Act Rts": "total_flowspec_ipv6_remote_active_routes",
    "Total Link State Rem Rts": "total_link_state_remote_routes",
    "Total Link State Rem Act Rts": "total_link_state_remote_active_routes",
    "Total SrPlcyIpv4 Rem Rts": "total_sr_policy_ipv4_remote_routes",
    "Total SrPlcyIpv4 Rem Act Rts": "total_sr_policy_ipv4_remote_active_routes",
}


def router_header(lines: list[str]) -> re.Match[str]:
    """Read the BGP router ID and both AS numbers without converting dotted ASNs."""
    if not lines:
        raise ValueError("Missing BGP router header")
    return match_row(
        rf"BGP Router ID:({IPV4_ADDRESS})\s+AS:(\d+(?:\.\d+)?)\s+"
        r"Local AS:(\d+(?:\.\d+)?)",
        lines[0],
    )
