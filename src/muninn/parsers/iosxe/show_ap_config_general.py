"""Parse general IOS-XE access point configuration."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import (
    add,
    cli_lines,
    counter_value,
    is_placeholder,
    named_blocks,
    read_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_config_general import ApConfigResultWithNulls

ApName = Annotated[str, SchemaDoc("Cisco AP name.")]
Radio = Annotated[str, SchemaDoc("Radio standard or slot label.")]
Slot = Annotated[str, SchemaDoc("Radio slot number.")]
Reason = Annotated[str, SchemaDoc("Reported radio reset or failure reason.")]


class Certificate(TypedDict, total=False):
    """Locally significant certificate details."""

    certificate_status: str
    issuer_certificate_hash: str
    certificate_expiry_time: str


class CoreDump(TypedDict, total=False):
    """Kernel core dump limits and counts."""

    configured_limit: int
    kernel_core_dumps_collected_on_ap: int


class ApSettings(TypedDict, total=False):
    """Individually labeled AP settings and operational values."""

    cisco_ap_identifier: str
    country_code: str
    mac_address: str
    ip_address_configuration: str
    ip_address: str
    ip_netmask: str
    gateway_ip_address: str
    fallback_ip_address_being_used: str
    domain: str
    name_server: str
    capwap_path_mtu: int
    capwap_active_window_size: int
    telnet_state: str
    cpu_type: str
    memory_type: str
    memory_size_kb: int
    ssh_state: str
    cisco_ap_location: str
    site_tag_name: str
    rf_tag_name: str
    policy_tag_name: str
    ap_join_profile: str
    flex_profile: str
    ap_filter_name: str
    primary_cisco_controller_name: str
    primary_cisco_controller_ip_address: str
    secondary_cisco_controller_name: str
    secondary_cisco_controller_ip_address: str
    tertiary_cisco_controller_name: str
    tertiary_cisco_controller_ip_address: str
    administrative_state: str
    operation_state: str
    nat_external_ip_address: str
    ap_certificate_type: str
    ap_mode: str
    ap_vlan_tagging_state: str
    ap_vlan_tag: int
    capwap_preferred_mode: str
    capwap_udp_lite: str
    ap_submode: str
    office_extend_mode: str
    dhcp_server: str
    remote_ap_debug: str
    logging_trap_severity_level: str
    logging_syslog_facility: str
    software_version: str
    boot_version: str
    mini_ios_version: str
    stats_reporting_period: int
    led_state: str
    led_flash_state: str
    led_flash_timer: int
    mdns_group_id: int
    mdns_rule_name: str
    poe_pre_standard_switch: str
    poe_power_injector_mac_address: str
    power_type_mode: str
    number_of_slots: int
    ap_model: str
    ios_version: str
    reset_button: str
    ap_serial_number: str
    management_frame_validation: str
    management_frame_protection: str
    ap_user_name: str
    ap_8021x_user_mode: str
    ap_8021x_user_name: str
    cisco_ap_system_logging_host: str
    cisco_ap_secured_logging_tls_mode: str
    ap_up_time: str
    ap_capwap_up_time: str
    join_date_and_time: str
    join_taken_time: str
    join_priority: int
    ap_link_latency: str
    ap_lag_configuration_status: str
    lag_support_for_ap: str
    rogue_detection: str
    rogue_containment_auto_rate: str
    rogue_containment_of_standalone_flexconnect_aps: str
    rogue_detection_report_interval: int
    rogue_ap_minimum_rssi: int
    rogue_ap_minimum_transient_time: int
    ap_tcp_mss_adjust: str
    ap_tcp_mss_size: int
    ap_ipv6_tcp_mss_adjust: str
    ap_ipv6_tcp_mss_size: int
    hyperlocation_admin_status: str
    retransmit_count: int
    retransmit_interval: int
    fabric_status: str
    fips_status: str
    wlancc_status: str
    usb_module_type: str
    usb_module_state: str
    usb_operational_state: str
    usb_override: str
    gas_rate_limit_admin_status: str
    wpa3_capability: str
    ewc_ap_capability: str
    awips_capability: str
    proxy_hostname: str
    proxy_port: int
    proxy_no_proxy_list: str
    grpc_server_status: str
    unencrypted_data_keep_alive: str
    local_dhcp_server: str
    traffic_distribution_statistics_capability: str
    dual_dfs_statistics: str
    radio_authority_ids: str
    serial_console_state: str
    ap_floor_id: str
    ap_location_mode: str
    ap_certificate_expiry_time: str
    ap_certificate_issuer_common_name: str
    ap_certificate_policy: str
    ap_lsc_authentication_state: str
    link_encryption: str
    mdns_group_method: str
    rogue_pmf_denial: str
    rloc: str
    control_plane_name: str
    aid_management_capability: str
    ap_upgrade_out_of_band_capability: str
    ap_statistics: str
    ap_power_derate_capability: str
    ap_pmk_propagation_capability: str
    ap_ftm_responder_capability: str
    ap_ftm_initiator_capability: str
    ap_uwb_responder_capability: str
    ap_uwb_initiator_capability: str
    standard_power_mode_6ghz: str
    mesh_dca_run_status: str
    last_mesh_dca_run: str
    meraki_capable_ap: str


class RadioStatistics(TypedDict, total=False):
    """Reason counts under each reported heading for one slot."""

    reset_reasons: dict[Reason, int]
    failure_reasons: dict[Reason, int]


class AccessPoint(ApSettings, total=False):
    """General configuration, regulatory domains, and per-slot counters."""

    ap_country_code: str
    ap_country: str
    regulatory_domain_allowed_by_country: dict[Radio, str]
    ap_regulatory_domain: dict[Radio, str]
    ap_capwap_dtls_lsc_status: Certificate
    ap_8021x_lsc_status: Certificate
    kernel_core_dump: CoreDump
    radio_statistics: dict[Slot, RadioStatistics]


class ApConfigResult(TypedDict):
    """General configuration by AP name."""

    access_points: dict[ApName, AccessPoint]


_SECTIONS = {
    "AP Regulatory Domain": "ap_regulatory_domain",
    "AP CAPWAP-DTLS LSC Status": "ap_capwap_dtls_lsc_status",
    "AP 802.1x LSC Status": "ap_8021x_lsc_status",
    "Kernel core dump": "kernel_core_dump",
}
_STATISTICS = {
    "Radio Reset Reason Statistics": "reset_reasons",
    "Radio Failure Reason Statistics": "failure_reasons",
}
_CERTIFICATE = {
    "Certificate status": "certificate_status",
    "Issuer certificate hash": "issuer_certificate_hash",
    "Certificate expiry time": "certificate_expiry_time",
}
_DUMP = {
    "Configured limit": "configured_limit",
    "Kernel core dumps collected on AP": "kernel_core_dumps_collected_on_ap",
}
_SPECIAL = {
    "AP Country Code": "ap_country_code",
    "Regulatory Domain Allowed by Country": "regulatory_domain_allowed_by_country",
    "6GHz Standard-Power mode": "standard_power_mode_6ghz",
    "Memory Size": "memory_size_kb",
}


def _domains(items: list[str]) -> dict[str, str]:
    domains: dict[str, str] = {}
    for item in items:
        radio, sep, domain = (part.strip() for part in item.partition(":"))
        if not sep or not re.fullmatch(r"Slot \d+|802\.\S+(?: \S+)?", radio):
            raise ValueError(f"Malformed AP regulatory domain: {item}")
        if not is_placeholder(domain) and " " in domain:
            raise ValueError(f"Malformed AP regulatory domain: {item}")
        add(domains, radio, domain, item)
    return {key: val for key, val in domains.items() if not is_placeholder(val)}


def _country(value: str, settings: dict[str, object]) -> None:
    code, _, country = value.partition(" -")
    if not is_placeholder(code.strip()):
        settings["ap_country_code"] = code.strip()
    if not is_placeholder(country.strip()):
        settings["ap_country"] = country.strip()


def _setting(line: str, settings: dict[str, object], seen: set[str]) -> None:
    label, sep, value = (part.strip() for part in line.partition(":"))
    key = _SPECIAL.get(
        label, re.sub(r"[^a-z0-9]+", "_", label.lower()).replace("802_1x", "8021x")
    )
    if (
        not sep
        or key in seen
        or (label not in _SPECIAL and key not in ApSettings.__annotations__)
    ):
        raise ValueError(f"Invalid or duplicate AP field: {line}")
    seen.add(key)
    if is_placeholder(value) or value.casefold() == "not configured":
        return
    if key == "ap_country_code":
        _country(value, settings)
    elif key == "regulatory_domain_allowed_by_country":
        settings[key] = _domains(re.split(r"\s+(?=802\.)", value))
    elif ApSettings.__annotations__[key] is int:
        number = value.removesuffix(" KB") if key == "memory_size_kb" else value
        if is_placeholder(number):
            return
        if not re.fullmatch(r"-?\d+", number):
            raise ValueError(f"Invalid numeric AP field: {line}")
        settings[key] = int(number)
    else:
        settings[key] = value


def _statistics(rows: deque[str]) -> dict[str, dict[str, int]]:
    slots: dict[str, dict[str, int]] = {}
    while rows and (slot := re.fullmatch(r"Slot (\d+)", rows[0].strip())):
        counts: dict[str, int] = {}
        add(slots, slot[1], counts, rows.popleft())
        while rows and rows[0][0].isspace():
            line = rows.popleft()
            reason, sep, value = (part.strip() for part in line.partition(":"))
            if not sep or not reason:
                raise ValueError(f"Malformed radio statistics: {line}")
            if (count := counter_value(value, line)) is not None:
                add(counts, reason, count, line)
    return slots


def _section(key: str, rows: deque[str]) -> object:
    body: list[str] = []
    while rows and rows[0][0].isspace():
        body.append(rows.popleft().strip())
    if key == "kernel_core_dump":
        return read_fields(body, _DUMP, set(_DUMP.values()), strict=True)
    if key == "ap_regulatory_domain":
        return _domains(body)
    return read_fields(body, _CERTIFICATE, set(), strict=True)


def _access_point(body: list[str]) -> AccessPoint:
    rows = deque(body)
    if not rows or not re.fullmatch("=+", rows[0].strip()):
        raise ValueError(
            f"Missing AP separator before {rows[0] if rows else 'end of output'}"
        )
    rows.popleft()
    settings: dict[str, object] = {}
    statistics: dict[str, dict[str, dict[str, int]]] = {}
    seen: set[str] = set()
    while rows:
        line = rows.popleft().strip()
        if key := _SECTIONS.get(line.removesuffix(":").rstrip()):
            add(settings, key, _section(key, rows), line)
        elif reason_type := _STATISTICS.get(line):
            if reason_type in seen:
                raise ValueError(f"Duplicate statistics heading: {line}")
            seen.add(reason_type)
            for slot, counts in _statistics(rows).items():
                statistics.setdefault(slot, {})[reason_type] = counts
            settings["radio_statistics"] = statistics
        else:
            _setting(line, settings, seen)
    if not settings:
        raise ValueError("Missing AP settings")
    return cast(AccessPoint, settings)


@register(
    OS.CISCO_IOSXE,
    r"show ap name (?P<name>[^\s|]+) config general",
    doc_template="show ap name <name> config general",
)
@register(OS.CISCO_IOSXE, "show ap config general")
class ShowApConfigGeneralParser(BaseParser[ApConfigResult, "ApConfigResultWithNulls"]):
    """Parse general settings for one or more APs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ApConfigResult:
        """Use the printed AP name to scope settings and nested reports."""
        blocks = named_blocks(
            cli_lines(output, aligned=True),
            re.compile(r"Cisco AP Name\s*:\s*(\S+)"),
            keep_spacing=True,
        )
        return {
            "access_points": {
                name: _access_point(body) for name, body in blocks.items()
            }
        }
