"""Parse 'show client detail <mac>' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    ApName,
    Field,
    assign,
    cells,
    dotted,
    interface,
    lines,
    match,
    number_or_text,
    present,
    put,
    quantity,
    settings,
    subsections,
    true_false,
    yes_no,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_client_detail import (
        ShowClientDetailResultWithNulls,
    )


ClientMac = Annotated[str, SchemaDoc("Client MAC address as printed.")]
Slot = Annotated[str, SchemaDoc("AP radio slot number.")]
Antenna = Annotated[str, SchemaDoc("Antenna number.")]


class Reading(TypedDict, total=False):
    """Age and strength of one antenna's measurement."""

    seconds_ago: int
    signal_dbm: int


class Capabilities(TypedDict, total=False):
    """Client capabilities."""

    cf_pollable: str
    cf_poll_request: str
    short_preamble: str
    pbcc: str
    channel_agility: str
    listen_interval: int
    fast_bss_transition: str
    dot11v_bss_transition: str


class WifiDirect(TypedDict, total=False):
    """Wi-Fi Direct capabilities."""

    wfd_capable: bool
    managed_wfd_capable: bool
    cross_connection_capable: bool
    support_concurrent_operation: bool


class Statistics(TypedDict, total=False):
    """Client counters and signal measurements."""

    bytes_received: int
    bytes_sent: int
    total_bytes_sent: int
    total_bytes_recv: int
    bytes_sent_last_90_seconds: int
    bytes_recv_last_90_seconds: int
    packets_received: int
    packets_sent: int
    interim_update_sent: int
    eap_id_request_msg_timeouts: int
    eap_id_request_msg_failures: int
    eap_request_msg_timeouts: int
    eap_request_msg_failures: int
    eap_key_msg_timeouts: int
    eap_key_msg_failures: int
    data_retries: int
    rts_retries: int
    duplicate_received_packets: int
    decrypt_failed_packets: int
    mic_failed_packets: int
    mic_missing_packets: int
    ra_packets_dropped: int
    policy_errors: int
    radio_signal_strength_indicator_dbm: int
    signal_to_noise_ratio_db: int


class RateLimiting(TypedDict, total=False):
    """Rate limiting counters by direction."""

    data_packets_received: int
    data_rx_packets_dropped: int
    data_bytes_received: int
    data_rx_bytes_dropped: int
    realtime_packets_received: int
    realtime_rx_packets_dropped: int
    realtime_bytes_received: int
    realtime_rx_bytes_dropped: int
    data_packets_sent: int
    data_tx_packets_dropped: int
    data_bytes_sent: int
    data_tx_bytes_dropped: int
    realtime_packets_sent: int
    realtime_tx_packets_dropped: int
    realtime_bytes_sent: int
    realtime_tx_bytes_dropped: int


class Client(TypedDict, total=False):
    """Association, policy, and radio statistics."""

    client_username: str
    ap_mac_address: str
    ap_name: str
    ap_radio_slot_id: int
    client_state: str
    client_user_group: str
    client_nac_oob_state: str
    wireless_lan_id: int
    ssid: str
    wireless_lan_profile_name: str
    hotspot_802_11u: str
    bssid: str
    connected_for_seconds: int
    channel: int
    ip_address: str
    gateway_address: str
    netmask: str
    association_id: int
    authentication_algorithm: str
    reason_code: int
    status_code: int
    session_timeout: int | str
    client_ccx_version: str
    qos_level: str
    avg_data_rate: int
    burst_data_rate: int
    avg_real_time_data_rate: int
    burst_real_time_data_rate: int
    dot1p_priority_tag: str
    cts_security_group_tag: str
    kts_cac_capability: bool
    qos_map_capability: bool
    wmm_support: str
    apsd_acs: list[str]
    current_rate: str
    supported_rates: list[float]
    mobility_state: str
    mobility_move_count: int
    security_policy_completed: bool
    policy_manager_state: str
    audit_session_id: str
    aaa_role_type: str
    local_policy_applied: str
    ipv4_acl_name: str
    flexconnect_acl_applied_status: str
    ipv4_acl_applied_status: str
    ipv6_acl_name: str
    ipv6_acl_applied_status: str
    layer2_acl_name: str
    layer2_acl_applied_status: str
    client_type: str
    mdns_status: str
    mdns_profile_name: str
    number_of_mdns_services_advertised: int
    policy_type: str
    authentication_key_management: str
    encryption_cipher: str
    protected_management_frame: bool
    management_frame_protection: bool
    eap_type: str
    interface: str
    vlan: int
    quarantine_vlan: int
    access_vlan: int
    local_bridging_vlan: int
    avc_profile_name: str
    client_capabilities: Capabilities
    client_wifi_direct_capabilities: WifiDirect
    client_statistics: Statistics
    client_rate_limiting_statistics: RateLimiting
    nearby_ap_statistics: dict[ApName, dict[Slot, dict[Antenna, Reading]]]
    dns_servers: list[str]
    client_dhcp_required: bool
    allowed_url_ip_addresses: list[str]


class ShowClientDetailResult(TypedDict):
    """Client details keyed by the printed MAC text."""

    clients: dict[ClientMac, Client]


def _rates(value: str) -> list[float]:
    return [float(rate) for rate in value.split(",")]


_LABELS: dict[str, Field] = {
    "Client Username": "client_username",
    "AP MAC Address": "ap_mac_address",
    "AP Name": "ap_name",
    "AP radio slot Id": ("ap_radio_slot_id", int),
    "Client State": "client_state",
    "Client User Group": "client_user_group",
    "Client NAC OOB State": "client_nac_oob_state",
    "Wireless LAN Id": ("wireless_lan_id", int),
    "Wireless LAN Network Name (SSID)": "ssid",
    "Wireless LAN Profile Name": "wireless_lan_profile_name",
    "Hotspot (802.11u)": "hotspot_802_11u",
    "BSSID": "bssid",
    "Connected For": ("connected_for_seconds", quantity("secs")),
    "Channel": ("channel", int),
    "IP Address": "ip_address",
    "Gateway Address": "gateway_address",
    "Netmask": "netmask",
    "Association Id": ("association_id", int),
    "Authentication Algorithm": "authentication_algorithm",
    "Reason Code": ("reason_code", int),
    "Status Code": ("status_code", int),
    "Session Timeout": ("session_timeout", number_or_text),
    "Client CCX version": "client_ccx_version",
    "QoS Level": "qos_level",
    "Avg data Rate": ("avg_data_rate", int),
    "Burst data Rate": ("burst_data_rate", int),
    "Avg Real time data Rate": ("avg_real_time_data_rate", int),
    "Burst Real Time data Rate": ("burst_real_time_data_rate", int),
    "802.1P Priority Tag": "dot1p_priority_tag",
    "CTS Security Group Tag": "cts_security_group_tag",
    "KTS CAC Capability": ("kts_cac_capability", yes_no),
    "Qos Map Capability": ("qos_map_capability", yes_no),
    "WMM Support": "wmm_support",
    "APSD ACs": ("apsd_acs", str.split),
    "Current Rate": "current_rate",
    "Supported Rates": ("supported_rates", _rates),
    "Mobility State": "mobility_state",
    "Mobility Move Count": ("mobility_move_count", int),
    "Security Policy Completed": ("security_policy_completed", yes_no),
    "Policy Manager State": "policy_manager_state",
    "Audit Session ID": "audit_session_id",
    "AAA Role Type": "aaa_role_type",
    "Local Policy Applied": "local_policy_applied",
    "IPv4 ACL Name": "ipv4_acl_name",
    "FlexConnect ACL Applied Status": "flexconnect_acl_applied_status",
    "IPv4 ACL Applied Status": "ipv4_acl_applied_status",
    "IPv6 ACL Name": "ipv6_acl_name",
    "IPv6 ACL Applied Status": "ipv6_acl_applied_status",
    "Layer2 ACL Name": "layer2_acl_name",
    "Layer2 ACL Applied Status": "layer2_acl_applied_status",
    "Client Type": "client_type",
    "mDNS Status": "mdns_status",
    "mDNS Profile Name": "mdns_profile_name",
    "No. of mDNS Services Advertised": ("number_of_mdns_services_advertised", int),
    "Policy Type": "policy_type",
    "Authentication Key Management": "authentication_key_management",
    "Encryption Cipher": "encryption_cipher",
    "Protected Management Frame": ("protected_management_frame", yes_no),
    "Management Frame Protection": ("management_frame_protection", yes_no),
    "EAP Type": "eap_type",
    "Interface": ("interface", interface),
    "VLAN": ("vlan", int),
    "Quarantine VLAN": ("quarantine_vlan", int),
    "Access VLAN": ("access_vlan", int),
    "Local Bridging VLAN": ("local_bridging_vlan", int),
    "AVC Profile Name": "avc_profile_name",
}
_CAPABILITIES: dict[str, Field] = {
    "CF Pollable": "cf_pollable",
    "CF Poll Request": "cf_poll_request",
    "Short Preamble": "short_preamble",
    "PBCC": "pbcc",
    "Channel Agility": "channel_agility",
    "Listen Interval": ("listen_interval", int),
    "Fast BSS Transition": "fast_bss_transition",
    "11v BSS Transition": "dot11v_bss_transition",
}
_WIFI_DIRECT: dict[str, Field] = {
    "WFD capable": ("wfd_capable", yes_no),
    "Manged WFD capable": ("managed_wfd_capable", yes_no),
    "Cross Connection Capable": ("cross_connection_capable", yes_no),
    "Support Concurrent Operation": ("support_concurrent_operation", yes_no),
}
_STATISTICS: dict[str, Field] = {
    "Number of Bytes Received": ("bytes_received", int),
    "Number of Bytes Sent": ("bytes_sent", int),
    "Total Number of Bytes Sent": ("total_bytes_sent", int),
    "Total Number of Bytes Recv": ("total_bytes_recv", int),
    "Number of Bytes Sent (last 90s)": ("bytes_sent_last_90_seconds", int),
    "Number of Bytes Recv (last 90s)": ("bytes_recv_last_90_seconds", int),
    "Number of Packets Received": ("packets_received", int),
    "Number of Packets Sent": ("packets_sent", int),
    "Number of Interim-Update Sent": ("interim_update_sent", int),
    "Number of EAP Id Request Msg Timeouts": ("eap_id_request_msg_timeouts", int),
    "Number of EAP Id Request Msg Failures": ("eap_id_request_msg_failures", int),
    "Number of EAP Request Msg Timeouts": ("eap_request_msg_timeouts", int),
    "Number of EAP Request Msg Failures": ("eap_request_msg_failures", int),
    "Number of EAP Key Msg Timeouts": ("eap_key_msg_timeouts", int),
    "Number of EAP Key Msg Failures": ("eap_key_msg_failures", int),
    "Number of Data Retries": ("data_retries", int),
    "Number of RTS Retries": ("rts_retries", int),
    "Number of Duplicate Received Packets": ("duplicate_received_packets", int),
    "Number of Decrypt Failed Packets": ("decrypt_failed_packets", int),
    "Number of Mic Failured Packets": ("mic_failed_packets", int),
    "Number of Mic Missing Packets": ("mic_missing_packets", int),
    "Number of RA Packets Dropped": ("ra_packets_dropped", int),
    "Number of Policy Errors": ("policy_errors", int),
    "Radio Signal Strength Indicator": (
        "radio_signal_strength_indicator_dbm",
        quantity("dBm"),
    ),
    "Signal to Noise Ratio": ("signal_to_noise_ratio_db", quantity("dB")),
}
_LIMITS: dict[str, Field] = {
    "Number of Data Packets Received": ("data_packets_received", int),
    "Number of Data Rx Packets Dropped": ("data_rx_packets_dropped", int),
    "Number of Data Bytes Received": ("data_bytes_received", int),
    "Number of Data Rx Bytes Dropped": ("data_rx_bytes_dropped", int),
    "Number of Realtime Packets Received": ("realtime_packets_received", int),
    "Number of Realtime Rx Packets Dropped": ("realtime_rx_packets_dropped", int),
    "Number of Realtime Bytes Received": ("realtime_bytes_received", int),
    "Number of Realtime Rx Bytes Dropped": ("realtime_rx_bytes_dropped", int),
    "Number of Data Packets Sent": ("data_packets_sent", int),
    "Number of Data Tx Packets Dropped": ("data_tx_packets_dropped", int),
    "Number of Data Bytes Sent": ("data_bytes_sent", int),
    "Number of Data Tx Bytes Dropped": ("data_tx_bytes_dropped", int),
    "Number of Realtime Packets Sent": ("realtime_packets_sent", int),
    "Number of Realtime Tx Packets Dropped": ("realtime_tx_packets_dropped", int),
    "Number of Realtime Bytes Sent": ("realtime_bytes_sent", int),
    "Number of Realtime Tx Bytes Dropped": ("realtime_tx_bytes_dropped", int),
}

_SECTIONS = {
    "Client Capabilities:": ("client_capabilities", _CAPABILITIES),
    "Client Wifi Direct Capabilities:": (
        "client_wifi_direct_capabilities",
        _WIFI_DIRECT,
    ),
    "Client Statistics:": ("client_statistics", _STATISTICS),
    "Client Rate Limiting Statistics:": ("client_rate_limiting_statistics", _LIMITS),
}
_NEARBY = "Nearby AP Statistics:"
_DNS = "DNS Server details:"
_EMPTY = {"Fast BSS Transition Details:", "Assisted Roaming Prediction List details:"}


def _nearby(rows: list[str]) -> dict:
    aps: dict = {}
    antennas: dict | None = None
    for row in rows:
        if radio := re.fullmatch(r"(.+?)\(slot (\d+)\)", row.strip()):
            antennas = {}
            put(aps.setdefault(radio[1], {}), radio[2], antennas, row)
        elif antennas is not None:
            reading = match(r"antenna(\d+):\s+(\S+) secs ago\.{2,}\s*(.+)", row)
            values = cells(
                row,
                (("seconds_ago", int), ("signal_dbm", quantity("dBm"))),
                reading.groups()[1:],
            )
            put(antennas, reading[1], values, row)
        else:
            raise ValueError(f"Missing AP and slot: {row}")
    return aps


def _dns(rows: list[str]) -> list[str]:
    servers = []
    for row in rows:
        label, address = dotted(row)
        if label != "DNS server IP":
            raise ValueError(f"Unexpected DNS row: {row}")
        if present(address):
            servers.append(address)
    return servers


def _client_fields(rows: list[str]) -> dict:
    fields = []
    extra: dict = {}
    while rows:
        row = rows.pop(0)
        if row.strip().startswith("Client Dhcp Required:"):
            assign(
                extra,
                ("client_dhcp_required", true_false),
                row.partition(":")[2].strip(),
                row,
            )
        elif row.strip() == "Allowed (URL)IP Addresses":
            if not rows:
                raise ValueError(f"Missing underline: {row}")
            match(r"-{3,}", rows.pop(0))
            put(extra, "allowed_url_ip_addresses", [], row)
        elif row.strip() not in _EMPTY:
            fields.append(row)
    return settings(fields, _LABELS) | extra


def _client(rows: list[str]) -> Client:
    # The DHCP field is slightly indented even when the preceding heading is absent.
    rows = [
        r.lstrip() if r.strip().startswith("Client Dhcp Required:") else r for r in rows
    ]
    groups = subsections(rows, set(_SECTIONS) | {_NEARBY, _DNS})
    result = _client_fields(groups.pop(""))
    if nearby := _nearby(groups.pop(_NEARBY, [])):
        result["nearby_ap_statistics"] = nearby
    if servers := _dns(groups.pop(_DNS, [])):
        result["dns_servers"] = servers
    for title, entries in groups.items():
        key, labels = _SECTIONS[title]
        if values := settings(entries, labels):
            result[key] = values
    if not result:
        raise ValueError("Missing client details")
    return cast(Client, result)


@register(
    OS.CISCO_AIREOS,
    r"show client detail (?P<mac>[^\s|]+)",
    doc_template="show client detail <mac>",
)
class ShowClientDetailParser(
    BaseParser[ShowClientDetailResult, "ShowClientDetailResultWithNulls"]
):
    """Parse 'show client detail <mac>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowClientDetailResult:
        """Read client details and preserve the reported MAC text."""
        rows = lines(output)
        label, mac = dotted(rows.pop(0))
        if label != "Client MAC Address" or not present(mac):
            raise ValueError(f"Missing client MAC: {label} {mac}")
        return {"clients": {mac: _client(rows)}}
