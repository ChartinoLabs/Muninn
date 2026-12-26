"""Parse 'show wlan all' on IOS-XE wireless controllers."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import (
    add,
    blocks,
    counter_value,
    is_placeholder,
    system_lines,
)
from ._wireless_counters import wireless_fields
from .show_wlan_summary import WlanId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wlan_all import ShowWlanAllResultWithNulls

RadioBand = Annotated[str, SchemaDoc("Radio band, such as 5ghz.")]
KeyManagementMethod = Annotated[str, SchemaDoc("Authentication key management method.")]


class BandEntry(TypedDict):
    """Configured or operational state and slot selection for one radio band."""

    state: NotRequired[str]
    slot: NotRequired[str]


class WlanSecurity(TypedDict, total=False):
    """Authentication, encryption, roaming, and web authentication settings."""

    dot11_authentication: str
    static_wep_keys: str
    wifi_protected_access: str
    wpa_ssn_ie: str
    wpa2_rsn_ie: str
    mpsk: str
    easy_psk: str
    aes_cipher: str
    ccmp256_cipher: str
    gcmp128_cipher: str
    gcmp256_cipher: str
    randomized_gtk: str
    wpa3_ie: str
    auth_key_management: dict[KeyManagementMethod, str]
    sae_pwe_method: str
    transition_disable: str
    cckm_tsf_tolerance: int
    cckm_tsf_tolerance_ms: int
    owe_transition_mode: str
    osen: str
    ft_support: str
    ft_reassociation_timeout: int
    ft_reassociation_timeout_seconds: int
    ft_over_the_ds_mode: str
    pmf_support: str
    pmf_association_comeback_timeout: int
    pmf_association_comeback_timeout_seconds: int
    pmf_sa_query_time: int
    pmf_sa_query_time_ms: int
    web_based_authentication: str
    conditional_web_redirect: str
    splash_page_web_redirect: str
    webauth_on_mac_filter_failure: str
    webauth_authentication_list_name: str
    webauth_authorization_list_name: str
    webauth_parameter_map: str


class AssistedRoaming(TypedDict, total=False):
    """Assisted roaming settings."""

    neighbor_list: str
    prediction_list: str
    dual_band_support: str


class Dot11vParameters(TypedDict, total=False):
    """IEEE 802.11v services and transition timers."""

    directed_multicast_service: str
    bss_max_idle: str
    protected_mode: str
    traffic_filtering_service: str
    bss_transition: str
    disassociation_imminent: str
    optimised_roaming_timer: int
    optimised_roaming_timer_tbtts: int
    timer: int
    timer_tbtts: int
    dual_neighbor_list: str
    wnm_sleep_mode: str


class Dot11axParameters(TypedDict, total=False):
    """802.11ax operation and scheduling settings."""

    operation_status: str
    ofdma_downlink: str
    ofdma_uplink: str
    mu_mimo_downlink: str
    mu_mimo_uplink: str
    bss_target_wake_up_time: str
    bss_target_wake_up_time_broadcast_support: str


class DeviceAnalytics(TypedDict, total=False):
    """Analytics advertisement and sharing settings."""

    advertise_support: str
    advertise_support_for_pc_analytics: str
    share_data_with_client: str


class ClientScanReport(TypedDict, total=False):
    """11k beacon radio measurement requests."""

    request_on_association: str
    request_on_roam: str


class WlanEntry(TypedDict, total=False):
    """One WLAN profile and its reported settings."""

    profile_name: str
    description: str
    ssid: str
    status: str
    broadcast_ssid: str
    advertise_apname: str
    universal_ap_admin: str
    max_associated_clients_per_wlan: int
    max_associated_clients_per_ap_per_wlan: int
    max_associated_clients_per_ap_radio_per_wlan: int
    okc: str
    number_of_active_clients: int
    chd_per_wlan: str
    wmm: str
    wifi_direct_policy: str
    channel_scan_defer_default_priorities: list[int]
    scan_defer_time_ms: int
    media_stream_multicast_direct: str
    ccx_aironet_ie_support: str
    peer_to_peer_blocking_action: str
    radio_policy: str
    configured_radio_bands: dict[RadioBand, BandEntry]
    operational_state_of_radio_bands: dict[RadioBand, BandEntry]
    dtim_period_dot11a: int
    dtim_period_dot11b: int
    local_eap_authentication: str
    mac_filter_authorization_list_name: str
    mac_filter_override_authorization_list_name: str
    accounting_list_name: str
    dot1x_authentication_list_name: str
    dot1x_authorization_list_name: str
    security: WlanSecurity
    band_select: str
    load_balancing: str
    multicast_buffer: str
    multicast_buffer_size: int
    multicast_buffers_frames: int
    ip_source_guard: str
    assisted_roaming: AssistedRoaming
    dot11v_parameters: Dot11vParameters
    dot11ac_mu_mimo: str
    dot11ax_parameters: Dot11axParameters
    dot11_protocols_2_4ghz: list[str]
    advanced_scheduling_requests_handling: list[str]
    mdns_gateway_status: str
    wifi_alliance_agile_multiband: str
    device_analytics: DeviceAnalytics
    client_scan_report: ClientScanReport
    wifi_to_cellular_steering: str
    client_steering_6ghz: str
    deny_laa_clients: str
    latency_measurements_announcements: str


class ShowWlanAllResult(TypedDict):
    """WLAN profiles keyed by WLAN identifier."""

    wlans: dict[WlanId, WlanEntry]


_PROFILE = r"WLAN Profile Name\s*:\s*(.*)"
_SETTINGS = {
    "Description": "description",
    "Network Name (SSID)": "ssid",
    "Status": "status",
    "Broadcast SSID": "broadcast_ssid",
    "Advertise-Apname": "advertise_apname",
    "Universal AP Admin": "universal_ap_admin",
    "Max Associated Clients per WLAN": "max_associated_clients_per_wlan",
    "Max Associated Clients per AP per WLAN": "max_associated_clients_per_ap_per_wlan",
    "Max Associated Clients per AP Radio per WLAN": (
        "max_associated_clients_per_ap_radio_per_wlan"
    ),
    "OKC": "okc",
    "Number of Active Clients": "number_of_active_clients",
    "CHD per WLAN": "chd_per_wlan",
    "WMM": "wmm",
    "WiFi Direct Policy": "wifi_direct_policy",
    "Scan Defer Time (msecs)": "scan_defer_time_ms",
    "Media Stream Multicast-direct": "media_stream_multicast_direct",
    "CCX - AironetIe Support": "ccx_aironet_ie_support",
    "Peer-to-Peer Blocking Action": "peer_to_peer_blocking_action",
    "Radio Policy": "radio_policy",
    "DTIM period for 802.11a radio": "dtim_period_dot11a",
    "DTIM period for 802.11b radio": "dtim_period_dot11b",
    "Local EAP Authentication": "local_eap_authentication",
    "Mac Filter Authorization list name": "mac_filter_authorization_list_name",
    "Mac Filter Override Authorization list name": (
        "mac_filter_override_authorization_list_name"
    ),
    "Accounting list name": "accounting_list_name",
    "802.1x authentication list name": "dot1x_authentication_list_name",
    "802.1x authorization list name": "dot1x_authorization_list_name",
    "Band Select": "band_select",
    "Load Balancing": "load_balancing",
    "Multicast Buffer": "multicast_buffer",
    "Multicast Buffer Size": "multicast_buffer_size",
    "Multicast Buffers (frames)": "multicast_buffers_frames",
    "IP Source Guard": "ip_source_guard",
    "802.11ac MU-MIMO": "dot11ac_mu_mimo",
    "mDNS Gateway Status": "mdns_gateway_status",
    "WIFI Alliance Agile Multiband": "wifi_alliance_agile_multiband",
    "WiFi to Cellular Steering": "wifi_to_cellular_steering",
    "6Ghz Client Steering": "client_steering_6ghz",
    "Latency Measurements Announcements": "latency_measurements_announcements",
}
_SECURITY = {
    "802.11 Authentication": "dot11_authentication",
    "Static WEP Keys": "static_wep_keys",
    "Wi-Fi Protected Access (WPA/WPA2/WPA3)": "wifi_protected_access",
    "WPA (SSN IE)": "wpa_ssn_ie",
    "WPA2 (RSN IE)": "wpa2_rsn_ie",
    "MPSK": "mpsk",
    "EasyPSK": "easy_psk",
    "AES Cipher": "aes_cipher",
    "CCMP256 Cipher": "ccmp256_cipher",
    "GCMP128 Cipher": "gcmp128_cipher",
    "GCMP256 Cipher": "gcmp256_cipher",
    "Randomized GTK": "randomized_gtk",
    "WPA3 (WPA3 IE)": "wpa3_ie",
    "SAE PWE Method": "sae_pwe_method",
    "Transition Disable": "transition_disable",
    "CCKM TSF Tolerance": "cckm_tsf_tolerance",
    "CCKM TSF Tolerance (msecs)": "cckm_tsf_tolerance_ms",
    "OWE Transition Mode": "owe_transition_mode",
    "OSEN": "osen",
    "FT Support": "ft_support",
    "FT Reassociation Timeout": "ft_reassociation_timeout",
    "FT Reassociation Timeout (secs)": "ft_reassociation_timeout_seconds",
    "FT Over-The-DS mode": "ft_over_the_ds_mode",
    "PMF Support": "pmf_support",
    "PMF Association Comeback Timeout": "pmf_association_comeback_timeout",
    "PMF Association Comeback Timeout (secs)": (
        "pmf_association_comeback_timeout_seconds"
    ),
    "PMF SA Query Time": "pmf_sa_query_time",
    "PMF SA Query Time (msecs)": "pmf_sa_query_time_ms",
    "Web Based Authentication": "web_based_authentication",
    "Conditional Web Redirect": "conditional_web_redirect",
    "Splash-Page Web Redirect": "splash_page_web_redirect",
    "Webauth On-mac-filter Failure": "webauth_on_mac_filter_failure",
    "Webauth Authentication List Name": "webauth_authentication_list_name",
    "Webauth Authorization List Name": "webauth_authorization_list_name",
    "Webauth Parameter Map": "webauth_parameter_map",
}
_SECTIONS = {
    "Assisted-Roaming": (
        "assisted_roaming",
        {
            "Neighbor List": "neighbor_list",
            "Prediction List": "prediction_list",
            "Dual Band Support": "dual_band_support",
        },
    ),
    "IEEE 802.11v parameters": (
        "dot11v_parameters",
        {
            "Directed Multicast Service": "directed_multicast_service",
            "BSS Max Idle": "bss_max_idle",
            "Protected Mode": "protected_mode",
            "Traffic Filtering Service": "traffic_filtering_service",
            "BSS Transition": "bss_transition",
            "Disassociation Imminent": "disassociation_imminent",
            "Optimised Roaming Timer": "optimised_roaming_timer",
            "Optimised Roaming Timer (TBTTS)": "optimised_roaming_timer_tbtts",
            "Timer": "timer",
            "Timer (TBTTS)": "timer_tbtts",
            "Dual Neighbor List": "dual_neighbor_list",
            "WNM Sleep Mode": "wnm_sleep_mode",
        },
    ),
    "802.11ax parameters": (
        "dot11ax_parameters",
        {
            "802.11ax Operation Status": "operation_status",
            "OFDMA Downlink": "ofdma_downlink",
            "OFDMA Uplink": "ofdma_uplink",
            "MU-MIMO Downlink": "mu_mimo_downlink",
            "MU-MIMO Uplink": "mu_mimo_uplink",
            "BSS Target Wake Up Time": "bss_target_wake_up_time",
            "BSS Target Wake Up Time Broadcast Support": (
                "bss_target_wake_up_time_broadcast_support"
            ),
        },
    ),
    "Device Analytics": (
        "device_analytics",
        {
            "Advertise Support": "advertise_support",
            "Advertise Support for PC analytics": "advertise_support_for_pc_analytics",
            "Share Data with Client": "share_data_with_client",
        },
    ),
    "Client Scan Report (11k Beacon Radio Measurement)": (
        "client_scan_report",
        {
            "Request on Association": "request_on_association",
            "Request on Roam": "request_on_roam",
        },
    ),
}
_INTEGERS = {
    "max_associated_clients_per_wlan",
    "max_associated_clients_per_ap_per_wlan",
    "max_associated_clients_per_ap_radio_per_wlan",
    "number_of_active_clients",
    "scan_defer_time_ms",
    "dtim_period_dot11a",
    "dtim_period_dot11b",
    "multicast_buffer_size",
    "multicast_buffers_frames",
    "cckm_tsf_tolerance",
    "cckm_tsf_tolerance_ms",
    "ft_reassociation_timeout",
    "ft_reassociation_timeout_seconds",
    "pmf_association_comeback_timeout",
    "pmf_association_comeback_timeout_seconds",
    "pmf_sa_query_time",
    "pmf_sa_query_time_ms",
    "optimised_roaming_timer",
    "optimised_roaming_timer_tbtts",
    "timer",
    "timer_tbtts",
}


def _pair(line: str) -> tuple[str, str]:
    label, sep, value = line.partition(":")
    if not sep or not label.strip():
        raise ValueError(f"Invalid WLAN setting: {line}")
    return label.strip(), value.strip()


def _bands(lines: list[str]) -> dict[str, BandEntry]:
    bands: dict[str, BandEntry] = {}
    current = None
    for line in lines:
        label, value = _pair(line)
        if re.fullmatch(r"\d+(?:\.\d+)?ghz", label, re.I):
            current = BandEntry()
            add(bands, label, current, line)
            if not is_placeholder(value):
                current["state"] = value
        elif label == "Slot" and current is not None:
            if not is_placeholder(value):
                current["slot"] = value
            current = None
        else:
            raise ValueError(f"Invalid radio band setting: {line}")
    return bands


def _security(lines: list[str]) -> dict:
    fields = []
    methods: dict[str, str] = {}
    method_indent = None
    seen_methods = False
    for line in lines:
        indent = len(line) - len(line.lstrip())
        if line.strip() == "Auth Key Management":
            if seen_methods:
                raise ValueError(f"Duplicate section: {line}")
            seen_methods = True
            method_indent = indent
        elif method_indent is not None and indent > method_indent:
            method, value = _pair(line)
            add(methods, method, value, line)
        else:
            method_indent = None
            fields.append(line)
    result: dict = wireless_fields(fields, _SECURITY, _INTEGERS)
    methods = {k: v for k, v in methods.items() if not is_placeholder(v)}
    if methods:
        result["auth_key_management"] = methods
    return result


def _values(rows: list[str], expected: str) -> Iterator[str]:
    for row in rows:
        label, value = _pair(row)
        if label != expected:
            raise ValueError(f"Expected {expected}: {row}")
        if not is_placeholder(value):
            yield value


def _priorities(rows: list[str]) -> list[int]:
    priorities = []
    for row in rows:
        label, value = _pair(row)
        if label != "Priority (default)":
            raise ValueError(f"Invalid scan priority: {row}")
        if (priority := counter_value(value, row)) is not None:
            priorities.append(priority)
    return priorities


def _section(heading: str, rows: list[str]) -> tuple[str, object]:
    if heading in _SECTIONS:
        key, labels = _SECTIONS[heading]
        return key, wireless_fields(rows, labels, _INTEGERS)
    if heading == "Security":
        return "security", _security(rows)
    if heading == "Channel Scan Defer Priority:":
        return "channel_scan_defer_default_priorities", _priorities(rows)
    if heading == "Configured Radio Bands":
        return "configured_radio_bands", _bands(rows)
    if heading == "Operational State of Radio Bands":
        return "operational_state_of_radio_bands", _bands(rows)
    if heading == "802.11 protocols in 2.4ghz band":
        return "dot11_protocols_2_4ghz", list(_values(rows, "Protocol"))
    if heading == "Locally Administered Address Configuration":
        settings = wireless_fields(
            rows, {"Deny LAA clients": "deny_laa_clients"}, set()
        )
        return "deny_laa_clients", settings.get("deny_laa_clients")
    raise ValueError(f"Unrecognized WLAN section: {heading} / {rows[0]}")


def _settings(lines: list[str]) -> dict:
    result: dict = {}
    fields = []
    scheduling = []
    for match, rows in blocks(lines, r"(\S.*)"):
        line = match[1]
        if rows:
            key, section = _section(line, rows)
            add(result, key, section, line)
        elif line.partition(":")[0].strip() == "Advanced Scheduling Requests Handling":
            _, value = _pair(line)
            if not is_placeholder(value):
                scheduling.append(value)
        else:
            fields.append(line)
    result = {k: v for k, v in result.items() if v}
    result.update(wireless_fields(fields, _SETTINGS, _INTEGERS))
    # Some releases print this setting both before and after the analytics section.
    if scheduling:
        result["advanced_scheduling_requests_handling"] = scheduling
    return result


@register(OS.CISCO_IOSXE, "show wlan all")
class ShowWlanAllParser(BaseParser[ShowWlanAllResult, "ShowWlanAllResultWithNulls"]):
    """Read WLAN settings from successive profile blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWlanAllResult:
        """Use the same WLAN IDs, profile names, and SSIDs as the summary."""
        wlans: dict[str, WlanEntry] = {}
        lines = system_lines(output, cls.command, aligned=True)
        for profile, body in blocks(lines, _PROFILE):
            if not body or not re.fullmatch("={3,}", body[0]):
                raise ValueError(f"Invalid WLAN divider: {body[:1]}")
            if len(body) < 2 or not (
                identifier := re.fullmatch(r"Identifier\s*:\s*(\d+)", body[1])
            ):
                raise ValueError(f"Missing WLAN identifier: {body[1:2]}")
            entry = cast(WlanEntry, _settings(body[2:]))
            if not is_placeholder(profile[1]):
                entry["profile_name"] = profile[1]
            add(wlans, identifier[1], entry, body[1])
        if not wlans:
            raise ValueError("Missing WLAN profiles")
        return ShowWlanAllResult(wlans=wlans)
