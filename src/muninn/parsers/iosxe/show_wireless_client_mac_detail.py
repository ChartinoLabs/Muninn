"""Parse show wireless client mac <mac> detail on IOS-XE."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    Required,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import ApName, Slot
from muninn.parsers.iosxe._wireless_detail import (
    Field,
    number_or_text,
    present,
    quantity,
    read_setting,
    settings,
    split_list,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_client_mac_detail import (
        ShowWirelessClientMacDetailResultWithNulls,
    )


AntennaId = Annotated[str, SchemaDoc("Antenna number in the AP radio slot.")]
AuthMethod = Annotated[str, SchemaDoc("Authentication method name.")]
ServiceTemplate = Annotated[str, SchemaDoc("Local service template name.")]
DeviceProtocol = Annotated[str, SchemaDoc("Protocol used for client classification.")]
TypeId = Annotated[str, SchemaDoc("Classification data type number.")]
Offset = Annotated[str, SchemaDoc("Hexadecimal offset in the protocol data.")]


class Antenna(TypedDict, total=False):
    """Signal reading for a nearby AP antenna."""

    seconds_ago: int
    signal_dbm: int


class Timeout(TypedDict):
    """Session timer duration and current countdown or state."""

    seconds: NotRequired[int]
    remaining_seconds: NotRequired[int]
    state: NotRequired[str]


class AaaServer(TypedDict):
    """Last AAA server tried."""

    server_ip: NotRequired[str]


class MethodStatus(TypedDict, total=False):
    """Authentication method status."""

    sm_state: str
    sm_bend_state: str
    authen_status: str


class LocalPolicy(TypedDict):
    """Local service template attributes."""

    priority: NotRequired[int]
    vlan: NotRequired[int | str]
    vlan_group: NotRequired[str]
    absolute_timer: NotRequired[int]


class ServerPolicies(TypedDict, total=False):
    """Policies received from the server."""

    vlan: str
    output_sgt: str
    url_redirect_acl: str
    url_redirect: str


class ResultantPolicies(TypedDict, total=False):
    """Effective policies for this client."""

    vlan: int | str
    vlan_group: str
    vlan_name: str
    absolute_timer: int
    output_sgt: str
    url_redirect_acl: str
    url_redirect: str


class ProtocolData(TypedDict):
    """Type length, Data field, and hex dump including the ASCII rendering."""

    length: int
    data: str
    dump: dict[Offset, str]


class SchedulingRequests(TypedDict):
    """Apple-specific scheduling capability."""

    regular_asr_support: NotRequired[str]


class SessionManager(TypedDict, total=False):
    """Attachment, authentication methods, and session policies."""

    point_of_attachment: str
    iif_id: str
    authorized: str
    session_timeout: int | str
    common_session_id: str
    acct_session_id: str
    last_tried_aaa_server_details: AaaServer
    auth_method_status_list: dict[AuthMethod, MethodStatus]
    local_policies: dict[ServiceTemplate, LocalPolicy]
    server_policies: ServerPolicies
    resultant_policies: ResultantPolicies


class Classification(TypedDict, total=False):
    """Client classification and per-protocol data by type."""

    device_type: str
    device_name: str
    protocol_map: str
    device_os: str
    protocols: dict[DeviceProtocol, dict[TypeId, ProtocolData]]


class RateLimits(TypedDict, total=False):
    """AAA QoS Rate Limit Parameters."""

    average_data_rate_upstream_kbps: int
    realtime_average_data_rate_upstream_kbps: int
    burst_data_rate_upstream_kbps: int
    realtime_burst_data_rate_upstream_kbps: int
    average_data_rate_downstream_kbps: int
    realtime_average_data_rate_downstream_kbps: int
    burst_data_rate_downstream_kbps: int
    realtime_burst_data_rate_downstream_kbps: int


class Mobility(TypedDict, total=False):
    """Mobility."""

    move_count: int
    role: str
    roam_type: str
    complete_timestamp: str


class ClientJoinTime(TypedDict, total=False):
    """Client Join Time."""

    join_time_of_client: str


class WifiDirect(TypedDict, total=False):
    """WiFi Direct Capabilities."""

    wifi_direct_capable: str


class ClientCapabilities(TypedDict, total=False):
    """Client Capabilities."""

    cf_pollable: str
    cf_poll_request: str
    short_preamble: str
    pbcc: str
    channel_agility: str
    listen_interval: int


class FastTransition(TypedDict, total=False):
    """Fast BSS Transition Details."""

    reassociation_timeout: int


class ClientStatistics(TypedDict, total=False):
    """Client Statistics."""

    bytes_received: int
    bytes_sent: int
    packets_received: int
    packets_sent: int
    data_retries: int
    rts_retries: int
    tx_total_dropped_packets: int
    duplicate_received_packets: int
    decrypt_failed_packets: int
    mic_failured_packets: int
    mic_missing_packets: int
    policy_errors: int
    radio_signal_strength_indicator_dbm: int
    signal_to_noise_ratio_db: int


class RadioMeasurement(TypedDict, total=False):
    """Radio Measurement Enabled Capabilities."""

    capabilities: list[str]


class ShowWirelessClientMacDetailResult(TypedDict, total=False):
    """Association, policies, capabilities, and statistics for one client."""

    client_mac_address: Required[str]
    client_mac_type: str
    client_duid: str
    client_ipv4_address: str
    client_ipv6_addresses: list[str]
    client_username: str
    ap_mac_address: str
    ap_name: str
    ap_slot: int
    client_state: str
    policy_profile: str
    ipsk_tag: str
    flex_profile: str
    wlan_id: int
    wlan_profile_name: str
    ssid: str
    bssid: str
    connected_for_seconds: int
    protocol: str
    channel: int
    client_iif_id: str
    association_id: int
    authentication_algorithm: str
    idle_state_timeout: str
    session_timeout: Timeout
    re_authentication_timeout: Timeout
    session_warning_time: str
    input_policy_name: str
    input_policy_state: str
    input_policy_source: str
    output_policy_name: str
    output_policy_state: str
    output_policy_source: str
    wmm_support: str
    u_apsd_support: str
    u_apsd_value: int
    apsd_acs: list[str]
    fastlane_support: str
    client_active_state: str
    power_save: str
    current_rate: str
    supported_rates: list[float]
    client_state_servers: str
    client_acls: str
    policy_manager_state: str
    last_policy_manager_state: str
    client_entry_create_time_seconds: int
    policy_type: str
    encryption_cipher: str
    authentication_key_management: str
    aaa_override_passphrase: str
    sae_pwe_method: str
    transition_disable_bitmap: str
    private_network: str
    private_network_drop_unicast: str
    encrypted_traffic_analytics: str
    protected_management_frame_802_11w: str
    eap_type: str
    vlan_override_after_webauth: str
    vlan: str
    multicast_vlan: int
    vrf_name: str
    central_nat: str
    dns_snooped_ipv4_addresses: str
    dns_snooped_ipv6_addresses: str
    dot11v_bss_transition: str
    dot11v_dms_capable: str
    qos_map_capable: str
    flexconnect_data_switching: str
    flexconnect_dhcp_status: str
    flexconnect_authentication: str
    flexconnect_central_association: str
    fabric_status: str
    rloc: str
    vnid: int
    sgt: int
    control_plane_name: str
    client_scan_report_time: str
    eogre: str
    max_client_protocol_capability: str
    wifi_to_cellular_steering: str
    cellular_capability: str
    session_manager: SessionManager
    nearby_ap_statistics: dict[ApName, dict[Slot, dict[AntennaId, Antenna]]]
    device_classification: Classification
    advanced_scheduling_requests: SchedulingRequests
    aaa_qos_rate_limit_parameters: RateLimits
    mobility: Mobility
    client_join_time: ClientJoinTime
    wifi_direct_capabilities: WifiDirect
    client_capabilities: ClientCapabilities
    fast_bss_transition_details: FastTransition
    client_statistics: ClientStatistics
    radio_measurement: RadioMeasurement


def _timeout(value: str) -> Timeout:
    row = re.fullmatch(rf"({NUMBER}) sec(?: \((.+)\))?", value)
    if not row:
        if value[0].isdecimal():
            raise ValueError(value)
        return Timeout(state=value)
    timeout = Timeout()
    if row[1].isdecimal():
        timeout["seconds"] = int(row[1])
    if row[2] and row[2].startswith("Remaining time:"):
        remaining = row[2].partition(":")[2].strip().removesuffix(" sec")
        if present(remaining):
            timeout["remaining_seconds"] = int(remaining)
    elif row[2] and present(row[2]):
        timeout["state"] = row[2]
    return timeout


def _rates(value: str) -> list[float]:
    return [float(rate) for rate in split_list(value)]


_LABELS: dict[str, Field] = {
    "Client MAC Type": "client_mac_type",
    "Client DUID": "client_duid",
    "Client IPv4 Address": "client_ipv4_address",
    "Client IPv6 Addresses": ("client_ipv6_addresses", split_list),
    "Client Username": "client_username",
    "AP MAC Address": "ap_mac_address",
    "AP Name": "ap_name",
    "AP slot": ("ap_slot", int),
    "Client State": "client_state",
    "Policy Profile": "policy_profile",
    "Ipsk Tag": "ipsk_tag",
    "Flex Profile": "flex_profile",
    "Wireless LAN Id": ("wlan_id", int),
    "WLAN Profile Name": "wlan_profile_name",
    "Wireless LAN Network Name (SSID)": "ssid",
    "BSSID": "bssid",
    "Connected For": ("connected_for_seconds", quantity("seconds")),
    "Protocol": "protocol",
    "Channel": ("channel", int),
    "Client IIF-ID": "client_iif_id",
    "Association Id": ("association_id", int),
    "Authentication Algorithm": "authentication_algorithm",
    "Idle state timeout": "idle_state_timeout",
    "Session Timeout": ("session_timeout", _timeout),
    "Re-Authentication Timeout": ("re_authentication_timeout", _timeout),
    "Session Warning Time": "session_warning_time",
    "Input Policy Name": "input_policy_name",
    "Input Policy State": "input_policy_state",
    "Input Policy Source": "input_policy_source",
    "Output Policy Name": "output_policy_name",
    "Output Policy State": "output_policy_state",
    "Output Policy Source": "output_policy_source",
    "WMM Support": "wmm_support",
    "U-APSD Support": "u_apsd_support",
    "U-APSD value": ("u_apsd_value", int),
    "APSD ACs": ("apsd_acs", split_list),
    "Fastlane Support": "fastlane_support",
    "Client Active State": "client_active_state",
    "Power Save": "power_save",
    "Current Rate": "current_rate",
    "Supported Rates": ("supported_rates", _rates),
    "Client State Servers": "client_state_servers",
    "Client ACLs": "client_acls",
    "Policy Manager State": "policy_manager_state",
    "Last Policy Manager State": "last_policy_manager_state",
    "Client Entry Create Time": (
        "client_entry_create_time_seconds",
        quantity("seconds"),
    ),
    "Policy Type": "policy_type",
    "Encryption Cipher": "encryption_cipher",
    "Authentication Key Management": "authentication_key_management",
    "AAA override passphrase": "aaa_override_passphrase",
    "SAE PWE Method": "sae_pwe_method",
    "Transition Disable Bitmap": "transition_disable_bitmap",
    "User Defined (Private) Network": "private_network",
    "User Defined (Private) Network Drop Unicast": "private_network_drop_unicast",
    "Encrypted Traffic Analytics": "encrypted_traffic_analytics",
    "Protected Management Frame - 802.11w": "protected_management_frame_802_11w",
    "EAP Type": "eap_type",
    "VLAN Override after Webauth": "vlan_override_after_webauth",
    "VLAN": "vlan",
    "Multicast VLAN": ("multicast_vlan", int),
    "VRF Name": "vrf_name",
    "Central NAT": "central_nat",
    "DNS Snooped IPv4 Addresses": "dns_snooped_ipv4_addresses",
    "DNS Snooped IPv6 Addresses": "dns_snooped_ipv6_addresses",
    "11v BSS Transition": "dot11v_bss_transition",
    "11v DMS Capable": "dot11v_dms_capable",
    "QoS Map Capable": "qos_map_capable",
    "FlexConnect Data Switching": "flexconnect_data_switching",
    "FlexConnect Dhcp Status": "flexconnect_dhcp_status",
    "FlexConnect Authentication": "flexconnect_authentication",
    "FlexConnect Central Association": "flexconnect_central_association",
    "Fabric status": "fabric_status",
    "RLOC": "rloc",
    "VNID": ("vnid", int),
    "SGT": ("sgt", int),
    "Control plane name": "control_plane_name",
    "Client Scan Report Time": "client_scan_report_time",
    "EoGRE": "eogre",
    "Max Client Protocol Capability": "max_client_protocol_capability",
    "WiFi to Cellular Steering": "wifi_to_cellular_steering",
    "Cellular Capability": "cellular_capability",
}

_SECTIONS: dict[str, tuple[str, dict[str, Field]]] = {
    "AAA QoS Rate Limit Parameters": (
        "aaa_qos_rate_limit_parameters",
        {
            "QoS Average Data Rate Upstream": (
                "average_data_rate_upstream_kbps",
                quantity("(kbps)"),
            ),
            "QoS Realtime Average Data Rate Upstream": (
                "realtime_average_data_rate_upstream_kbps",
                quantity("(kbps)"),
            ),
            "QoS Burst Data Rate Upstream": (
                "burst_data_rate_upstream_kbps",
                quantity("(kbps)"),
            ),
            "QoS Realtime Burst Data Rate Upstream": (
                "realtime_burst_data_rate_upstream_kbps",
                quantity("(kbps)"),
            ),
            "QoS Average Data Rate Downstream": (
                "average_data_rate_downstream_kbps",
                quantity("(kbps)"),
            ),
            "QoS Realtime Average Data Rate Downstream": (
                "realtime_average_data_rate_downstream_kbps",
                quantity("(kbps)"),
            ),
            "QoS Burst Data Rate Downstream": (
                "burst_data_rate_downstream_kbps",
                quantity("(kbps)"),
            ),
            "QoS Realtime Burst Data Rate Downstream": (
                "realtime_burst_data_rate_downstream_kbps",
                quantity("(kbps)"),
            ),
        },
    ),
    "Mobility": (
        "mobility",
        {
            "Move Count": ("move_count", int),
            "Mobility Role": "role",
            "Mobility Roam Type": "roam_type",
            "Mobility Complete Timestamp": "complete_timestamp",
        },
    ),
    "Client Join Time": (
        "client_join_time",
        {
            "Join Time Of Client": "join_time_of_client",
        },
    ),
    "WiFi Direct Capabilities": (
        "wifi_direct_capabilities",
        {
            "WiFi Direct Capable": "wifi_direct_capable",
        },
    ),
    "Client Capabilities": (
        "client_capabilities",
        {
            "CF Pollable": "cf_pollable",
            "CF Poll Request": "cf_poll_request",
            "Short Preamble": "short_preamble",
            "PBCC": "pbcc",
            "Channel Agility": "channel_agility",
            "Listen Interval": ("listen_interval", int),
        },
    ),
    "Fast BSS Transition Details": (
        "fast_bss_transition_details",
        {
            "Reassociation Timeout": ("reassociation_timeout", int),
        },
    ),
    "Client Statistics": (
        "client_statistics",
        {
            "Number of Bytes Received": ("bytes_received", int),
            "Number of Bytes Received from Client": ("bytes_received", int),
            "Number of Bytes Sent": ("bytes_sent", int),
            "Number of Bytes Sent to Client": ("bytes_sent", int),
            "Number of Packets Received": ("packets_received", int),
            "Number of Packets Received from Client": ("packets_received", int),
            "Number of Packets Sent": ("packets_sent", int),
            "Number of Packets Sent to Client": ("packets_sent", int),
            "Number of Data Retries": ("data_retries", int),
            "Number of RTS Retries": ("rts_retries", int),
            "Number of Tx Total Dropped Packets": ("tx_total_dropped_packets", int),
            "Number of Duplicate Received Packets": ("duplicate_received_packets", int),
            "Number of Decrypt Failed Packets": ("decrypt_failed_packets", int),
            "Number of Mic Failured Packets": ("mic_failured_packets", int),
            "Number of Mic Missing Packets": ("mic_missing_packets", int),
            "Number of Policy Errors": ("policy_errors", int),
            "Radio Signal Strength Indicator": (
                "radio_signal_strength_indicator_dbm",
                quantity("dBm"),
            ),
            "Signal to Noise Ratio": ("signal_to_noise_ratio_db", quantity("dB")),
        },
    ),
    "Radio Measurement Enabled Capabilities": (
        "radio_measurement",
        {
            "Capabilities": ("capabilities", split_list),
        },
    ),
}
_SESSION: dict[str, Field] = {
    "Point of Attachment": "point_of_attachment",
    "IIF ID": "iif_id",
    "Authorized": "authorized",
    "Session timeout": ("session_timeout", number_or_text),
    "Common Session ID": "common_session_id",
    "Acct Session ID": "acct_session_id",
}
_CLASSIFICATION: dict[str, Field] = {
    "Device Type": "device_type",
    "Device Name": "device_name",
    "Protocol Map": "protocol_map",
    "Device OS": "device_os",
}

_METHOD: dict[str, Field] = {
    "SM State": "sm_state",
    "SM Bend State": "sm_bend_state",
    "Authen Status": "authen_status",
}


_LOCAL: dict[str, Field] = {
    "VLAN": ("vlan", number_or_text),
    "Vlan Group": "vlan_group",
    "Absolute-Timer": ("absolute_timer", int),
}
_SERVER: dict[str, Field] = {
    "VLAN": "vlan",
    "Output SGT": "output_sgt",
    "URL Redirect ACL": "url_redirect_acl",
    "URL Redirect": "url_redirect",
}
_RESULTANT: dict[str, Field] = {
    **_SERVER,
    **_LOCAL,
    "VLAN Name": "vlan_name",
}


def _methods(lines: Lines) -> dict[str, MethodStatus]:
    methods: dict[str, MethodStatus] = {}
    while row := lines.take(r"Method\s*:\s*(.+)"):
        if present(row[1]):
            add(methods, row[1], cast(MethodStatus, settings(lines, _METHOD)), row[0])
    return methods


def _templates(lines: Lines) -> dict[str, LocalPolicy]:
    templates: dict[str, LocalPolicy] = {}
    while row := lines.take(rf"Service Template\s*:\s*(.+) \(priority ({NUMBER})\)"):
        policy = cast(LocalPolicy, settings(lines, _LOCAL))
        if row[2].isdecimal():
            policy["priority"] = int(row[2])
        add(templates, row[1], policy, row[0])
    return templates


def _session(lines: Lines) -> SessionManager:
    result = cast(SessionManager, settings(lines, _SESSION))
    if lines.take("Last Tried Aaa Server Details:"):
        result["last_tried_aaa_server_details"] = cast(
            AaaServer, settings(lines, {"Server IP": "server_ip"})
        )
    if lines.take("Auth Method Status List"):
        result["auth_method_status_list"] = _methods(lines)
    if lines.take("Local Policies:"):
        result["local_policies"] = _templates(lines)
    if lines.take("Server Policies:"):
        result["server_policies"] = cast(ServerPolicies, settings(lines, _SERVER))
    if lines.take("Resultant Policies:"):
        result["resultant_policies"] = cast(
            ResultantPolicies, settings(lines, _RESULTANT)
        )
    return result


def _nearby(lines: Lines) -> dict[str, dict[str, dict[str, Antenna]]]:
    aps: dict[str, dict[str, dict[str, Antenna]]] = {}
    while row := lines.take(r"(.+) \(slot (\d+)\)"):
        antennas: dict[str, Antenna] = {}
        add(aps.setdefault(row[1], {}), row[2], antennas, row[0])
        while signal := lines.take(
            rf"antenna (\d+): (?:(\d+) s ago|{MISSING}(?: s ago)?)\s+\.+\s+"
            rf"(?:(-?\d+)\s+dBm|{MISSING}(?:\s+dBm)?)"
        ):
            entry = Antenna()
            if signal[2]:
                entry["seconds_ago"] = int(signal[2])
            if signal[3]:
                entry["signal_dbm"] = int(signal[3])
            add(antennas, signal[1], entry, signal[0])
        if not antennas:
            raise ValueError(f"Missing antenna readings: {lines.next_line or row[0]}")
    return aps


def _protocol_data(lines: Lines) -> dict[str, ProtocolData]:
    entries: dict[str, ProtocolData] = {}
    while row := lines.take(r"Type\s*:\s*(\d+)\s+(\d+)"):
        data = lines.expect(r"Data\s*:\s*(\S+)")[1]
        entry = ProtocolData(length=int(row[2]), data=data, dump={})
        while dump := lines.take(r"([a-fA-F\d]{8})\s+((?:[\da-fA-F]{2}\s+)+\|.*\|)"):
            add(entry["dump"], dump[1], dump[2], dump[0])
        if not entry["dump"]:
            raise ValueError(f"Missing protocol dump: {lines.next_line or row[0]}")
        add(entries, row[1], entry, row[0])
    return entries


def _classification(lines: Lines) -> Classification:
    # Older output starts with Device Type and reuses the label Protocol.
    lines.take("Device Classification Information:")
    result = cast(Classification, settings(lines, _CLASSIFICATION))
    while protocol := lines.take(r"(?:Device )?Protocol\s*:\s*(\S+)"):
        add(
            result.setdefault("protocols", {}),
            protocol[1],
            _protocol_data(lines),
            protocol[0],
        )
    return result


def _scheduling(lines: Lines) -> SchedulingRequests:
    lines.expect("Advanced Scheduling Requests Details:")
    lines.take(r"Apple Specific Requests\(ASR\) Capabilities/Statistics:")
    return cast(
        SchedulingRequests,
        settings(lines, {"Regular ASR support": "regular_asr_support"}),
    )


def _read_section(lines: Lines, values: dict) -> bool:
    line = lines.next_line
    title = line.removesuffix(":").rstrip()
    if title in _SECTIONS:
        lines.rows.popleft()
        key, labels = _SECTIONS[title]
        add(values, key, settings(lines, labels), line)
    elif lines.take("Session Manager:"):
        add(values, "session_manager", _session(lines), line)
    elif lines.take("Nearby AP Statistics:"):
        add(values, "nearby_ap_statistics", _nearby(lines), line)
    elif (
        line == "Device Classification Information:"
        or line.partition(":")[0].strip() in _CLASSIFICATION
    ):
        add(values, "device_classification", _classification(lines), line)
    elif line == "Advanced Scheduling Requests Details:":
        add(values, "advanced_scheduling_requests", _scheduling(lines), line)
    else:
        return False
    return True


@register(
    OS.CISCO_IOSXE,
    rf"show wireless client mac (?P<mac>{MAC_ADDRESS}) detail",
    doc_template="show wireless client mac <mac> detail",
)
class ShowWirelessClientMacDetailParser(
    BaseParser[
        ShowWirelessClientMacDetailResult, "ShowWirelessClientMacDetailResultWithNulls"
    ]
):
    """Parse show wireless client mac <mac> detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessClientMacDetailResult:
        """Read the CLI output."""
        lines = Lines(output, rf"show wireless client mac {MAC_ADDRESS} detail")
        address = lines.expect(rf"Client MAC Address\s*:\s*({MAC_ADDRESS})")[1]
        values: dict = {"client_mac_address": address}
        seen: set[str] = set()
        while lines.next_line:
            if _read_section(lines, values):
                continue
            # Only the headings are printed for these two sections.
            if lines.take("Client Scan Reports|Assisted Roaming Neighbor List"):
                continue
            read_setting(lines.rows.popleft(), _LABELS, values, seen)
        return cast(ShowWirelessClientMacDetailResult, values)
